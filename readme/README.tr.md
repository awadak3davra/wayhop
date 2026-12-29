<div align="center">

<img src="../.github/assets/banner.png" alt="WayHop" width="760">

**Modern VPN ve proxy protokolleri için yük devretme, seçici yönlendirme ve kendini geri alabilen bir "Uygula" sunan router web paneli.**

[English](../README.md) · [Русский](../README.ru.md) · [Українська](README.uk.md) · [Беларуская](README.be.md) · [Deutsch](README.de.md) · [Español](README.es.md) · [Français](README.fr.md) · [Português](README.pt.md) · **Türkçe** · [فارسی](README.fa.md) · [简体中文](README.zh-CN.md)

[![Lisans: MIT](https://img.shields.io/badge/license-MIT-22a06b?style=flat-square)](../LICENSE)
[![Sürüm](https://img.shields.io/badge/release-v0.6.8-0097dc?style=flat-square)](../../../releases/latest)
[![Go](https://img.shields.io/badge/go-1.25+-00ADD8?style=flat-square&logo=go&logoColor=white)](../go.mod)
[![Platformlar](https://img.shields.io/badge/router-OpenWrt%20%C2%B7%20Keenetic%20%C2%B7%20Entware-151c28?style=flat-square)](#desteklenen-platformlar-ve-işlemciler)
[![Mimariler](https://img.shields.io/badge/arch-mipsle%20%C2%B7%20mips%20%C2%B7%20arm%20%C2%B7%20arm64%20%C2%B7%20amd64-555?style=flat-square)](#desteklenen-platformlar-ve-işlemciler)

</div>

<div align="center">
<img src="../.github/assets/wayhop-demo.gif" alt="WayHop web paneline kısa bir bakış" width="820">
</div>

## Nedir

WayHop, web arayüzü içine derlenmiş tek bir statik Go ikili dosyasıdır. Router'ınızda servis olarak
çalışır ve [sing-box](https://github.com/SagerNet/sing-box)'ı tarayıcıdan yönetir. Bir paylaşım
bağlantısı, abonelik URL'si veya `.conf` yapıştırın, bunun üzerinden neyin geçeceğini seçin ve
"Uygula"ya basın.

Kendi portunu dinler (varsayılan olarak `:8088`), kendi yapılandırmasını ve çekirdekte kendi
yönlendirme kurallarını yazar. Router'ın yerleşik VPN yapılandırmasını değiştirmez ve yalnızca kendi
işaretlediği trafiği yönlendirir; bu yüzden yazılımın zaten yaptığı işlerle yan yana durabilir.

**Kimler için.** Hâlihazırda OpenWrt ya da `/opt` altında Entware kullanan (stok yazılımlı Keenetic
router'ların çoğu buna dahildir) ve şu anda sing-box JSON'unu, ilke tabanlı yönlendirme betiklerini
ve SSH oturumlarını elle yürüten kişiler için.

**Ne değildir.** Bir VPN hizmeti değildir: sunucularınızı kendiniz sağlarsınız. Yazılımın yerini
almaz. Bir protokol uygulaması değildir: başkalarının bakımını yaptığı çekirdek programları yönetir.

**Ne kadar olgun.** Henüz 1.0 öncesindedir ve sürüm numarası da bunu gösterir. Panel, yönlendirme
düzlemleri ve uygulama/geri alma yolu OpenWrt ve Keenetic cihazlarda her gün kullanılıyor; her
sürüm, bir gerileme olduğunda derlemeyi durduran bir denetim setinden geçer. 1.0 öncesi olmanın
pratikteki anlamı şudur: kayıtlı yapılandırma biçimi sürümler arasında yeni alanlar kazanabilir
(bunlar atılmaz, dönüştürülür) ve eski adı yanıltıcı olan bir ayarın adı değişebilir. Güncellemeler
yapılandırmanızı korur; kurulum programı ikili dosyayı değiştirmeden önce yedek alır.

<div align="center">
<img src="../.github/assets/dashboard.png" alt="WayHop paneli" width="820">
</div>

<details align="center">
<summary><b>Diğer ekran görüntüleri</b></summary>

| Bağlantılar | Yük devretme grupları |
|:---:|:---:|
| <img src="../.github/assets/connections.png" width="400"> | <img src="../.github/assets/failover.png" width="400"> |
| **Yönlendirme** | **Tanılama** |
| <img src="../.github/assets/routing.png" width="400"> | <img src="../.github/assets/diagnostics.png" width="400"> |

</details>

## Onu farklı kılan nedir

- **"Uygula" varsayılan olarak geri alınabilir.** Uygulanan değişiklikler yeniden başlatmaya kadar
  geçerlidir; siz "Kaydet"e basana kadar flash belleğe hiçbir şey yazılmaz. Uygulamadan sonra router
  internet bağlantısını kaybederse WayHop önceki yapılandırmayı kendiliğinden geri getirir
  (varsayılan: yaklaşık 45 saniye boyunca başarısız olan bağlantı denetimlerinden sonra). Son çare
  olarak korumalı bir otomatik yeniden başlatma da vardır, ancak siz açmadıkça kapalıdır.

- **Çekirdeğin yapabildiği yerde çekirdekte yönlendirme.** Yönlendirme kuralları, WayHop'un kendi
  tablo adı ve kendi fwmark değeriyle bir ilke tabanlı yönlendirme planına derlenir (OpenWrt'de bir
  `nftables` tablosu, KeeneticOS'ta `ipset` + `iptables` mangle işaretleri). `fast` modunda genel
  LAN trafiği kullanıcı alanına hiç girmez; yalnızca sizin ayırdığınız hedefler başka yola
  yönlendirilir.

- **Panel, cihazın yapamayacağı şeyi reddeder.** Her yönlendirme modu, eşleştirme ölçütü ve protokol
  üç ayrı soruyla değerlendirilir: bu işletim sistemi bunu yapabilir mi, bu derlemenin uygulama
  yoluna bağlı mı, gereken ikili dosyalar ve modüller şu anda mevcut mu. Yanıtı açık bir "evet"
  olmayan mod yalnızca arayüzde soluk gösterilmez, API tarafından reddedilir; böylece "Uygula",
  hiçbir şey taşımayacak bir veri yolu için başarı bildiremez.

- **Bir şeyi göremediğinde bunu söyler.** Ölçecek bir şey bulamayan tanılama, yeşil bir "başarılı"
  yerine `n/a` bildirir. Tamamen çekirdek tarafından taşınan bir yönlendirme listesi, yanıltıcı bir
  `0` bayt sayacı yerine *kernel yönlendirmeli* olarak etiketlenir.

- **Uygulayana kadar bağımlılık yok.** İkili dosyanın çalışma zamanı bağımlılığı yoktur; arayüz,
  tanılama, içe aktarma ve yapılandırma sing-box kurulmadan da çalışır. sing-box, bir proxy
  yapılandırmasını gerçekten çalıştırmak için gerekir. Tamamen çekirdekte çalışan bir
  WireGuard/AmneziaWG veri yolunun ona ihtiyacı yoktur; `fast` modunda (KeeneticOS ve OpenWrt)
  şifreli DNS'in ve uzak `.srs` listelerinin de yoktur: WayHop'un kendi ileticisi DoH, DoT ve
  şifresiz çözümleyicilere hizmet verir ve kural kümelerini kendisi okur. Bu yüzden proxy çekirdeği
  yalnızca bir bağlantı ya da sadece onda bulunan bir özellik ona gerçekten ihtiyaç duyduğunda
  başlar.

- **Paylaşılan adreslerin sorun çıkardığı listeler için FakeIP** (KeeneticOS `fast` modu). Listedeki
  her ad, `198.18.0.0/15` aralığından yalnızca kendisine ait bir adres alır ve listenin kendi tüneli
  üzerinden çözülür; böylece listedeki bir adla aynı CDN adresini paylaşan bir site onun peşinden
  tünele girmez.

## Protokoller

| Protokol | Notlar | Ne ile çalışır |
|---|---|---|
| **VLESS** | Reality veya TLS, uTLS parmak izleri; TCP, WebSocket, gRPC, HTTP/2, HTTPUpgrade | sing-box |
| **VMess** | aynı aktarımlar | sing-box |
| **Trojan** | TLS, aynı aktarımlarla | sing-box |
| **Shadowsocks** | AEAD ve SS-2022 şifreleri; `obfs-local` / `v2ray-plugin` olduğu gibi iletilir | sing-box |
| **Hysteria2** | QUIC, Salamander gizlemesi, port atlama; genel adresi olmayan bir sunucuya Hysteria realm üzerinden erişim (sing-box 1.14+) | sing-box |
| **TUIC v5** | QUIC, seçilebilir tıkanıklık denetimi, `native`/`quic` UDP aktarımı | sing-box |
| **AnyTLS** | SNI ve uTLS parmak izi seçenekleriyle TLS | sing-box |
| **Snell** | v4 (isteğe bağlı HTTP gizlemesi) ve v6 (trafik biçimlendirme); Clash veya Surge yapılandırmasındaki v5, v4 olarak çalışır | sing-box 1.14+ |
| **WireGuard** | varsa çekirdek arayüzü, yoksa sing-box uç noktası | çekirdek / sing-box |
| **AmneziaWG** | WireGuard ve ek olarak dolgu paketleriyle gizleme (1.x, 2.0 ve 3.x parametreleri) | çekirdek / `amneziawg-go` |
| **ByeDPI** | tünel değildir: her bağlantının başlangıcının biçimini değiştiren, router üzerinde çalışan yerel bir proxy'dir (paket bölme ve benzeri teknikler); bir yönlendirme listesini herhangi bir çıkış gibi ona gönderin (KeeneticOS'ta henüz yok) | `ciadpi` (Bileşenler) |
| **OpenConnect** | Cisco AnyConnect / ocserv, GlobalProtect, Fortinet, F5, Pulse ve NC: kullanıcı + parola, grup, TOTP, sunucu sertifikası sabitleme; formda girilir (bir profil biçimi yoktur) | sing-box 1.14+ |
| **SSH** | SSH ile oturum açılabilen herhangi bir sunucu, üzerine hiçbir şey kurmadan: kullanıcı + parola veya özel anahtar (ve parolası), sunucunun ana makine anahtarları sabitlenmiş olarak; bunlar olmadan her sunucu kabul edilir ve uygulama öncesi inceleme bunu belirtir. Yalnızca TCP: UDP yoktur, bu yüzden aramalar, oyunlar ve UDP üzerinden DNS buradan geçmez | sing-box |
| **OpenVPN** | sertifikaları içinde olan istemci profilleri (`.ovpn`): UDP veya TCP, birden çok sunucu, `tls-auth` / `tls-crypt` / `tls-crypt-v2`, kullanıcı + parola veya istemci sertifikası, statik anahtar | sing-box 1.14+ |

Şunlardan içe aktarılabilir: `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`,
`hysteria2+realm://`, `tuic://`, `anytls://`, `wireguard://`, `ssh://` (kullanıcı ve parola; anahtar
ve ana makine anahtarları forma girilir); bir WireGuard veya AmneziaWG `.conf` dosyası; bir Clash /
Clash-Meta YAML dosyası; bir sing-box yapılandırması; bir OpenVPN `.ovpn` profili; Surge `[Proxy]`
satırları veya bir Surge profili; ya da bir abonelik URL'si. Abonelikler base64 ile düz metni ayırt
eder, tek bir bozuk kayıt tüm grubu düşürmesin diye her bağlantıyı ayrı ayrı içe aktarır ve
yinelenenleri görünen ada göre değil, içeriğe göre (aynı protokol, sunucu, port ve kimlik bilgileri)
ayıklar.

Panel sizin için bir sunucu da kurabilir: **Sunucu Kur**, yeni bir Debian/Ubuntu VPS üzerinde
AmneziaWG, WireGuard, VLESS-Reality, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS veya Snell
için, tekrar çalıştırılması güvenli bir kurulum betiği oluşturur ve (SSH üzerinden) çalıştırır,
ardından betiğin yazdırdığı istemci yapılandırmasını içe aktarır; ayrıca bir MTProto proxy (telemt)
ekleyip telefonlar için `tg://proxy` bağlantısını verebilir. Kimlik bilgileri saklanmaz ve günlüğe
yazılmaz.

Router, Telegram'ı tünel olmadan kendisi de taşıyabilir: **Telegram köprüsü**,
[tg-ws-proxy-rs](https://github.com/valnesfjord/tg-ws-proxy-rs) (Bileşenler) programını LAN
adresinde yerel bir MTProto proxy olarak çalıştırır; o da her istemcinin bağlantısını WebSocket ve
TLS üzerinden Telegram'ın kendi web alan adlarına ya da bir Cloudflare alan adı veya Worker'ı
üzerinden taşır. Yalnızca LAN'ı dinler, root olmadan çalışır ve QR kodlu bir `tg://proxy` bağlantısı
verir (Ayarlar → Telegram köprüsü).

## Desteklenen platformlar ve işlemciler

| | OpenWrt | `/opt` altında Entware (Keenetic dahil) |
|---|:---:|:---:|
| Kurulum, servis olarak çalışma, kendini güncelleme | evet | evet |
| Tüm protokoller, yük devretme, sağlık, tanılama | evet | evet |
| `mixed` ve `tun` yönlendirme | evet | evet |
| Çekirdekte ilke tabanlı yönlendirme (`fast` / `hybrid`) | `nftables` gerekir | `ipset` + `iptables` gerekir |
| `fast` modunda alan adlarını ayırma (TUN olmadan) | `dnsmasq-full` nftables kümeleriyle | `dnsmasq` ipset'leriyle |

Başlatma sistemleri: OpenWrt'de `procd` (`/usr/sbin`, `/etc/wayhop`, `/etc/init.d`), Entware'de
busybox sysvinit (`/opt/sbin`, `/opt/etc/wayhop`, `/opt/etc/init.d/S99wayhop`). Paket yöneticileri:
`opkg` (24.10'a kadar OpenWrt ve Entware) veya `apk` (OpenWrt 25.12+).

İşlemciler: `mipsle`, `mips` (big-endian), `arm` (ARMv7), `arm64`, `amd64`. MIPS derlemeleri
softfloat'tır. **ARMv6, ARMv5 ve 32 bit x86 reddedilir**: yayımlanan `arm` derlemesi ARMv7 içindir
ve daha eski bir işlemci çekirdeğinde çöker; kurulum programı onu kurmak yerine durur. `uname -m`
çıktısındaki yalın `arm` belirsizdir ve o da reddedilir; işlemcinin ARMv7 olduğunu biliyorsanız
`--arch arm` ekleyin.

### Denenmiş yazılımlar

Yalnızca gerçekten çalıştırılmış olanlar. Diğerleri de çalışabilir, ancak burada kimse denemedi.

| Yazılım | İşlemci | Ne denendi |
|---|---|---|
| OpenWrt 25.12.6, daha önce 25.12.2 | arm64 (MediaTek Filogic) | Bir ev router'ında: kurulum ve güncelleme, alan adı listeleriyle `fast` yönlendirme, WireGuard ve AmneziaWG, yük devretme, HTTPS üzerinden panel |
| KeeneticOS 5.2.1, daha önce 5.1 | arm64, Entware ile | Bir ev router'ında: kurulum ve güncelleme, alan adı listeleriyle `fast` yönlendirme, KeeneticOS'un kendi WireGuard ve AmneziaWG bağlantıları, yük devretme, HTTPS üzerinden panel |
| OpenWrt 25.12.0, 24.10.4, 23.05.5, 22.03.6, 21.02.7 | x86-64 | Her sürümden önce bir kapsayıcıda: paket kurulur, yükseltilir ve kaldırılır. Yönlendirme yok |

**Bir router üzerinde denenmedi:** `mipsle`, `mips` ve `arm` derlemeleri, 5.1'den önceki ve
5.2.1'den sonraki KeeneticOS ve başka yazılımlardaki Entware. Bunlar her sürüm için derlenir ve
denetlenir, daha fazlası yapılmaz. WayHop sizin cihazınızda çalışıyorsa ya da çalışmıyorsa, modeli
ve yazılım sürümünü belirten bir sorun kaydı bu tabloyu doldurmaya yardımcı olur.

## Gereksinimler

- **Router'da root kabuğu** (SSH). Kurulum programı bir başlatma betiği ve çekirdek yönlendirme
  kuralları yazar; ayrıcalıksız bir mod yoktur.
- WayHop'un kurulduğu dosya sisteminde (Entware'de `/opt`, OpenWrt'de overlay) **yaklaşık 30 MB boş
  alan**: ikili dosya arm64'te yaklaşık 26 MB, MIPS'te 30 MB, indirme ise yaklaşık 10 MB'tır.
  Kurulum programı önce yeri ölçer ve sığmıyorsa hiçbir şeyi değiştirmez; güncelleme sırasında yer
  çok azsa eski ikili dosyayı yenisinin yanında değil, sıkıştırılmış olarak saklar. İhtiyacınız
  olursa sing-box yaklaşık 45 MB daha yer kaplar; OpenWrt kurulum programı onu yalnızca
  yeterli yer varsa önerir.
- Keenetic veya başka bir stok yazılım kullanıyorsanız **önceden kurulmuş Entware**: WayHop `/opt`
  içine kurulur ve Entware'i sizin için hazırlamaz. OpenWrt'de ek bir şey gerekmez.
- **RAM**: boştayken birkaç on megabayt kullanır. Kurulum programı bunu zorunlu kılmaz, yalnızca
  bildirir; çünkü asıl sınırı yanında çalıştırdığınız proxy çekirdeği belirler: belleği çok tüketen
  taraf WayHop değil, sing-box'tır. Aşağıdaki tek satırlık kurulum 128 MB veya daha fazla belleği
  olan bir router ister.
- Kurulum programının kendisi için `curl` veya `wget` ile `sha256sum` veya `openssl`.

## Kurulum

Her router için tek satır; router üzerinde, SSH ile, root olarak:

```sh
wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
```

Önce router'ı denetler, sonra WayHop'u kurar ve panelin adresini yazdırır. Aynı satır daha sonra
güncelleme veya kaldırma için bir menü gösterir. Bu işte yeni misiniz? Sade bir dille [adım adım
anlatım](../docs/INSTALL_SIMPLE.md).

Entware'de (Keenetic ve diğerleri) önce curl ekleyin: oradaki `wget` sertifikaları denetlemez.

```sh
opkg update && opkg install curl ca-bundle && curl -fsSL https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
```

Menüyü kullanmak istemiyorsanız komut `sh -s --` ifadesinden sonra yazılır:

```sh
wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh -s -- update     # veya: status, remove, remove --all, install
```

`remove` ayarları ve bağlantıları korur; `remove --all` sorduktan sonra onları da siler. `--dry-run`
ne yapılacağını söyler ve hiçbir şeyi değiştirmez, `--yes` soruları yanıtlar, `--lang ru` veya
`--lang en` dili belirler. Uygun olmayan bir router'da (32 bit x86, ARMv6, Entware'i olmayan bir
Keenetic, 128 MB'tan az bellek, çok az boş yer, yanlış saat) herhangi bir şey değiştirilmeden önce
nedeni açıklanır.

OpenWrt'de paketi WayHop'un imzalı paket deposundan kurar: anahtarlar betiğin içindedir ve imzayı
paket yöneticisi denetler. `opkg`'si imza denetlemeyen Entware'de ise yayımlanan sürümün kendi
kurulum programını çalıştırır; bu, aşağıda anlatılıyor.

### Yayımlanan bir sürümden

Aynısı, paket deposu olmadan, doğrudan en son sürümden:

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

25.12.7'den önceki OpenWrt'de sistemin kendi `wget` programı github.com'un yanıtlarında takılır, bu
yüzden bu yol `curl` gerektirir (`apk add curl` veya `opkg install curl`). Diğer yerlerde onun
yerine `wget -qO-` da çalışır.

Önyükleme betiği işlemciyi ve türü (OpenWrt veya Entware) algılar, en son kararlı sürümü bulur ve
`SHA256SUMS.txt` dosyasını tar arşivinden **önce** indirir. Dosya listede tam olarak bir kez
geçmiyorsa veya özeti bozuksa devam etmeyi reddeder; ardından indirilen arşivin SHA-256 değerini
doğrular ve uyuşmazsa kurmayı reddeder. Doğrulama hiçbir zaman atlanmaz. `usign` veya `signify`
kurulu olan yerlerde (OpenWrt) `SHA256SUMS.txt.sig` dosyasını da betiğe gömülü bir açık anahtarla
doğrular. Bu cihazlarda eksik veya geçersiz bir imza uyarı değil, kurulumu durduran bir hatadır.
Diğer yerlerde kaynağın gerçekliğinin bağımsız olarak doğrulanmadığı konusunda uyarır ve GitHub'dan
HTTPS ile alınan SHA-256 değerini zorunlu tutar. Doldurulacak bir şey yoktur: ne sürüm, ne mimari,
ne de paket adı.

`curl` veya `wget` ile `sha256sum` veya `openssl` gerektirir. Bunlardan biri eksikse açıklama
yaparak durur.

Seçenekler:

```sh
curl … | WAYHOP_VERSION=vX.Y.Z sh     # belirli bir sürümü sabitle
curl … | WAYHOP_PRERELEASE=1 sh       # en yeni ön sürüme izin ver
```

Ortam değişkeni `curl`'den önce değil, **`sh`'den önce** yazılır: `curl`'ün önünde olursa kurulum
programını çalıştıran kabuğa hiç ulaşmaz. Kurulum programı seçenekleri için önce betiği indirin,
sonra seçenekleri `--` işaretinin ardından verin:

```sh
curl -fsSLO https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh
sh bootstrap.sh -- --port 8089
```

Önyükleme betiğinin kendisine verilen `--arch mipsle`, `--openwrt` ve `--entware` otomatik
algılamanın yerine geçer.

### Kurulum programı ne yapar

Ön denetimleri yapar (boş flash, RAM, saat/NTP, internet erişimi ve `ip` / `ipset` / `iptables`
yönlendirme bağımlılıkları), sonra çakışmaları arar (arayüz portunu zaten dinleyen bir şey,
`keen-pbr`, başıboş bir `sing-box`, önceki bir kurulum) ve her birini çözmeyi önerir. `curl`'den
boru ile çalıştırıldığında TTY yoktur, bu yüzden her soru varsayılan yanıtını alır. Bu
varsayılanlardan biri "evet"tir, çünkü router'ın kendi düzeninde bir değişiklik değil, kurulumun
parçasıdır: eksik yönlendirme paketleri. sing-box için varsayılan "hayır"dır (`fast` modunun ona
ihtiyacı yoktur); kurmak için `--with-sing-box` ekleyin. Kalanlar temkinlidir: `:8088` portunu tutan
şeye dokunmak yerine WayHop'u boş bir porta (8089, 8090, 8091, 8099 veya 18088) taşır ve yabancı bir
servisi hiçbir zaman devre dışı bırakmaz. Ardından ikili dosyayı atomik bir değişimle ve dönüşümlü
tek bir yedekle kurar, başlatma betiğini ve varsayılan bir yapılandırmayı kurar, servisi başlatır ve
arayüzün yanıt verdiğini denetler.

Sonunda şuna benzer bir çıktı verir:

```
  == Done ==
  + version:  wayhop 0.6.x (abc1234, 2026-12-11T00:00:00Z)
  + UI is up (HTTP 200 on :8088)
  open  ->  http://198.51.100.1:8088
```

Çıkış kodu gerçek sonucu yansıtır: arayüz açılmadıysa sıfırdan farklıdır.

## Kurulumdan sonra

1. **Yazdırılan URL'yi açın.** İlk ekran *Bu WayHop panelini güvenceye alın* ekranıdır ve siz yanıt
   verene kadar panel kapalıdır: her API çağrısı `operator setup is required` döndürür ve router'da
   hiçbir şey değiştirilemez. Her tünelin özel anahtarını tutan bir panel, yalnızca henüz kimse
   yanıt vermedi diye kendini açmaz. Yanıt vermenin iki yolu vardır:

   - **Bir yönetici hesabı oluşturmak**: olağan seçim. Varsayılan parola yoktur; parolalar en az 12
     karakterdir ve yalnızca Argon2id özeti olarak saklanır.
   - **Parolasız çalıştırmayı seçmek**: zaten başka bir korumanın arkasındaki bir panel için bilerek
     sunulur. İki açık tıklama gerektirir, form neyi açık bıraktığını belirtir, seçim kaydedilir ve
     Ayarlar → Hesap bölümünde geri alınabilir. Kayıtlı bir parola her zaman üstündür: bir hesap var
     olduğunda bu seçenek yok sayılır.

2. Proxy protokollerini taşıyan **sing-box**'tır ve kurulum programı onu kurmayı zaten önermiştir;
   `curl`'den boru ile çalıştırıldığında `--with-sing-box` vermediğiniz sürece onu atlar (OpenWrt
   overlay'i onu alamayacak kadar küçükse de atlar). Reddettiyseniz veya router için paketi yoksa
   onu daha sonra `opkg install sing-box` ile ya da router'da sing-box ve `amneziawg-go`'yu kurup
   güncelleyebilen **Bileşenler** sayfasından ekleyin. WayHop proxy çekirdeğini algılar ve
   "Uygula"yı etkinleştirir. (WireGuard ve AmneziaWG doğrudan çekirdekte yönlendirilir ve bunların
   hiçbirine ihtiyaç duymaz; tek istisna, router'ın kendi AmneziaWG'sinin kabul ettiğinden daha yeni
   ayarları olan bir bağlantıdır: o, `amneziawg-go` üzerinde çalışır. Keenetic'te önce bir
   KeeneticOS güncellemesi arayın: 4.2 AmneziaWG 1'i, 5.1 AmneziaWG 2'yi, 5.2 ise AmneziaWG 3'ü
   getirir.)

3. **Bir bağlantı ekleyin**: bir link, abonelik URL'si, `.conf` veya Clash yapılandırması
   yapıştırın.

4. **Bir yük devretme grubu oluşturun ve Uygula'ya basın.** Üç tür grup vardır: *en hızlı* (çalışan
   üyeler içinde gecikmesi en düşük olan), *sırayla* (sizin sıranıza göre çalışan ilk üye; birinci
   üye 5 dakika boyunca çalıştıktan sonra ona geri dönülür) ve *elle* (siz seçersiniz). Bir üye
   ancak belirlenen sayıda başarısız denetimden sonra (varsayılan 3) ya da bağlantısı koptuğunda
   hemen bırakılır; seçim, yeniden uygulamadan ve yeniden başlatmadan sonra da korunur. Bir grupta,
   tüm üyeler devre dışı kaldığında grubun trafiğini durduran bir kill switch (acil kesme)
   bulunabilir.

5. Uygulanan değişiklikler yeniden başlatmaya kadar geçerlidir. **Kaydet** onları kalıcı yapar.
   Arada bağlantı koparsa önceki yapılandırma kendiliğinden geri gelir. **Güvenli Test** bir adım
   daha ileri gider: süresi dolmadan (süre uzatılabilir) "Koru ve Kaydet"e basmazsanız, her şey
   yolunda görünse bile router eski haline döner.

Panel İngilizce ve on çeviriyle sunulur (Rusça, Ukraynaca, Belarusça, Farsça, Türkçe, İspanyolca,
Fransızca, Almanca, Portekizce, Basitleştirilmiş Çince); tarayıcıya yalnızca seçilen dil gönderilir
ve Farsça sağdan sola gösterilir.

## Güncelleme

Aynı satırı yeniden yapıştırıp 1'i seçin veya `update` ile çalıştırın. Paket olarak kurulan WayHop
paket yöneticisinde kalır; yayımlanan sürümden yapılan kurulum yine yayımlanan sürümden güncellenir.
Böyle bir güncellemede kurulum programı mevcut yapılandırmanızı ve arayüz portunu korur, geçerli
ikili dosyayı yedekler, yenisini atomik olarak yerine koyar ve çalıştığını denetler. Yeni sürüm
açılmazsa önceki ikili dosyayı geri getirir, yeniden başlatır ve sıfırdan farklı bir kodla çıkar;
eski sürüm çalışmaya devam eder. Yalnızca WayHop'un kendi servisi durdurulur; yabancı bir
`sing-box`'a asla dokunulmaz.

**Bileşenler** sayfası da WayHop'un kendisini panelden güncelleyebilir; isteğe bağlı otomatik
denetim de vardır. Her router'da, yalnızca geliştiricinin imzasını taşıyan bir sürümü kurar. Paket
deposundan yapılan kurulumlar bunun yerine `opkg upgrade wayhop` (OpenWrt 25.12+ üzerinde
`apk upgrade wayhop`) kullanabilir.

Güncellemeden sonra **İncele ve Uygula** sayfasını açıp bir kez uygulayın: o zamana kadar router,
önceki sürümün oluşturduğu kuralları kullanmayı sürdürür. Nelerin değiştiğini [değişiklik
günlüğünde](../CHANGELOG.md) bulabilirsiniz.

## Kaldırma

Aynı satırı yeniden yapıştırıp 2'yi seçin veya `remove` ile çalıştırın (`remove --all` ayarları ve
bağlantıları da siler). Bir paketi, yayımlanan sürümden yapılmış bir kurulumu veya üst üste yapılmış
ikisini de kaldırır.

Elle: yayımlanan sürümün kurulum programı, kaldırma betiğini yapılandırmanızın yanına kaydeder ve
sonunda yolunu yazdırır:

```sh
sh /opt/etc/wayhop/uninstall.sh     # OpenWrt: sh /etc/wayhop/uninstall.sh
```

Yalnızca WayHop'u durdurur ve yalnızca WayHop'a ait yolları kaldırır: ikili dosya, dönüşümlü yedeği,
başlatma betiği, `nft` tablosu ve kendi fwmark değerini taşıyan `ip` kuralları (hem IPv4 hem IPv6).
Ortak bağımlılıklar (`ip`, `ipset`, `iptables`, `sing-box`) hiçbir zaman kaldırılmaz, yabancı bir
tabloya veya kurala da asla dokunulmaz. Yapılandırma ve kayıtlı bağlantılar varsayılan olarak
**korunur**; `--purge` onları da siler. Neleri koruduğunu bildirir.

### Çevrimdışı veya elle kurulum

İnterneti olan bir bilgisayarda [sürümler](../../../releases/latest) sayfasından mimarinize uygun
iki dosyayı indirin (`wayhop-<ver>-<arch>[-openwrt].tar.gz` ve `SHA256SUMS.txt`), ikisini de
router'a kopyalayın, sonra doğrulayıp kurun:

```sh
grep " $(ls wayhop-*.tar.gz)$" SHA256SUMS.txt | sha256sum -c -    # OK yazdırmalıdır
mkdir -p wr && tar -xzf wayhop-*.tar.gz -C wr && cd wr && sh ./install.sh
```

`SHA256SUMS.txt` dosyasında `.ipk` ve `.apk` paketleri de listelenir; bu yüzden listenin tamamını
değil, yalnızca indirdiğiniz dosyayı denetleyin.

| `uname -m` | Mimari | Entware / Keenetic | OpenWrt |
|---|---|---|---|
| `mips` (little-endian) | `mipsle` | `wayhop-<ver>-mipsle.tar.gz` | `…-mipsle-openwrt.tar.gz` |
| `mips` (big-endian) | `mips` | `wayhop-<ver>-mips.tar.gz` | `…-mips-openwrt.tar.gz` |
| `armv7l` | `arm` | `wayhop-<ver>-arm.tar.gz` | `…-arm-openwrt.tar.gz` |
| `aarch64` | `arm64` | `wayhop-<ver>-arm64.tar.gz` | `…-arm64-openwrt.tar.gz` |
| `x86_64` | `amd64` | `wayhop-<ver>-amd64.tar.gz` | `…-amd64-openwrt.tar.gz` |

MIPS router'lar her iki durumda da yalnızca `mips` bildirir; önyükleme betiği iki derleme arasında
seçim yapmak için bayt sırasını busybox'ın ELF başlığından okur. Arşivi elle seçiyorsanız ve emin
değilseniz yaygın olan `mipsle`'dir (MT7621 ve Keenetic cihazların çoğu).

İmzalı bir paket deposu da vardır. Anahtar ve depo satırı için [depo
sayfasına](https://awadak3davra.github.io/wayhop-feed/) bakın, sonra `opkg install wayhop` veya
`apk add wayhop` çalıştırın. Ayrıca her sürüme, çevrimdışı paket kurulumu için `.ipk` ve `.apk`
paketleri doğrudan eklenir.

### AmneziaWG 3.1

Aynı depoda, WayHop'un kendi CI sisteminin özgün projenin sabitlenmiş commit'lerinden derlediği en
yeni AmneziaWG (3.1) de bulunur:

- **OpenWrt: çekirdek modülü.** `kmod-amneziawg`, `amneziawg-tools` (netifd'nin `amneziawg`
  protokolüyle birlikte) ve `luci-proto-amneziawg`; her sürüm ve her hedef için ayrı derlenir, çünkü
  bir çekirdek modülü yalnızca derlendiği çekirdeğin tam kendisinde yüklenir. OpenWrt 24.10.8,
  25.12.5 ve 25.12.7 için şu hedeflerde derlenmiştir: ramips/mt7621, ramips/mt76x8,
  mediatek/filogic, mediatek/mt7622, ath79/generic, ipq40xx/generic, qualcommax/ipq807x,
  mvebu/cortexa9, bcm27xx/bcm2711, x86/64, rockchip/armv8, malta/le ve armsr/armv8 (tam liste
  packaging/awg/targets.txt dosyasındadır). Kurulu hali yaklaşık 0,3 MB'tır ve neredeyse hiç RAM
  kullanmaz; bu yüzden az flash veya belleği olan router'lar için doğru yol budur.
- **Diğer her yerde** (başka OpenWrt sürümleri veya hedefleri, Keenetic ve diğer Entware
  router'ları): kullanıcı alanında çalışan motor olan `amneziawg-go`; indirmesi yaklaşık 1,4 MB,
  kurulu hali 3,3-3,8 MB'tır ve paket arabelleklerini sınırlayan bir yamayla derlenmiştir
  ([Sınırlamalar](#sınırlamalar) bölümüne bakın).

Router'ın kabuğunda `install-awg.sh` yolu kendisi seçer, önce flash ve RAM'i denetler, kurduğunu
doğrular ve hata olursa geri alır:

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/install-awg.sh | sh -s -- --dry-run
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/install-awg.sh | sh -s -- --yes
```

`--mode kmod` veya `--mode userspace` yolu elle belirler, `--uninstall` kurduklarını kaldırır,
`--restart-network` ise yeni bir `amneziawg` protokolünün hemen etkili olması için netifd'yi yeniden
başlatır (aksi halde bu, router bir sonraki kez yeniden başladığında olur; netifd'nin yeniden
başlatılması tüm bağlantıları kısa süreliğine keser). WayHop kurulum programları `--with-awg`
seçeneğini kabul eder; **Bileşenler** sayfası da aynı paketleri planlar, kurar ve kaldırır.

## Yönlendirme

Listeler; alan adı, IP/CIDR, GeoSite/GeoIP, kaynak IP, kaynak port, kaynak MAC veya giriş arayüzüne
göre eşleşir. MAC ve giriş arayüzüne göre eşleştirme yalnızca çekirdek düzleminde vardır; alan adı
ve coğrafi eşleştirme proxy çekirdeğini gerektirir.

Panelle birlikte, herkese açık alan adı listesi ve hizmet IP'si kaynaklarından derlenmiş yaklaşık
kırk beş hazır kural kümesi gelir. Düz IP/CIDR veya düz alan adı kaynaklarına dayanan hazır kümeler
proxy çekirdeğine hiç ihtiyaç duymaz; derlenmiş `.srs` kural kümeleri duyar. IP'ye göre ayrılan
hedefler, HTTPS üzerinden bir önek kaynağından veya bir ASN listesi için RIPEstat'ın duyurulan
öneklerinden kendiliğinden yenilenebilir.

Zaten kullandığınız listeler **Yönlendirme → İçe aktar** ile taşınır: Keenetic'in kendi
`object-group fqdn` listeleri veya yapıştırılmış bir HydraRoute Neo `domain.conf` / `ip.list`.
Seçilen her grup, belirlediğiniz çıkışta sıradan bir yönlendirme listesi olur; taşınamayanlar
nedeniyle birlikte sayılır, hiçbir listede bulunmaması gereken önekler de buna dahildir (varsayılan
rota, özel ve CGNAT aralıkları, loopback, multicast).

Dört yönlendirme modu, hız ile trafiğin ne kadar ince eşleştirilebildiği arasında farklı dengeler
kurar:

| Mod | Genel LAN trafiği | Ayrılan hedefler | Gereken |
|---|---|---|---|
| `mixed` | yakalanmaz; yalnızca yerel SOCKS/HTTP proxy'sine ayarlanmış uygulamalar | yok | hiçbir şey |
| `tun` | tümü sing-box TUN üzerinden | alan adı veya IP | sing-box |
| `hybrid` | TUN üzerinden | çekirdekte ayrılan IP/CIDR ve ayrıca TUN'un algıladığı alan adları | sing-box + çekirdek düzlemi |
| `fast` | çekirdeğin hızlı yolunda kalır | çekirdekte ayrılan IP/CIDR ve ayrıca router'daki `dnsmasq`'ın çözdüğü alan adları | çekirdek düzlemi |

`fast` modunda her şeyi yakalayan bir TUN yoktur; hızlı olmasının nedeni de bedeli de tam olarak
budur. SNI'yı okuyacak bir TUN olmadığından bir ad, router'daki `dnsmasq` onu çözdüğünde eşleşir
(OpenWrt'de `dnsmasq-full`, KeeneticOS'ta Entware'in `dnsmasq`'ı); bu yüzden bir uygulamanın kendi
şifreli DNS'i üzerinden sorduğu ad gözden kaçar. Yeni bir router'da ilk inceleme, router'ın
yapabildiğine göre `fast` ya da `hybrid` seçer; başka bir mod Ayarlar bölümünde seçilir ve bir sonraki
uygulamada etkili olur; router'ın gerçekleştiremeyeceği bir mod kaydedilmez, reddedilir.

Bir liste, adlandırılmış cihaz gruplarıyla da sınırlanabilir; böylece bir kural LAN'daki bazı
cihazlar için geçerli olur, diğerleri için olmaz. Cihaza göre kapsam, kaynak MAC ve giriş arayüzüne
göre eşleştirme çekirdek düzleminin özellikleridir ve bu düzlemin kullanılamadığı yerlerde bulunmaz.

## DNS

DNS sayfası çözümleyici zincirini belirler: DoH, DoT, DoQ ve DoH3 sunucuları, isteğe bağlı FakeIP ve
şifreli sunucuları zorunlu tutan, şifresiz bir yerel çözümleyicinin son yanıt olarak kalmasına izin
vermeyen bir sızıntı koruması modu. Hangi çözümleyicinin neyi yanıtladığını ve bunun şifreli olup
olmadığını görebilmeniz için sorgunun yolunu çizer ve sınırını açıkça belirtir: kendi DoH veya DoT
çözümleyicisini kullanan bir istemci, üstündeki satırların hiçbirinden geçmez ve buradaki hiçbir şey
bunu engellemez. `fast` modunda WayHop'un kendi ileticisi şifresiz, DoH ve DoT sunucularını hiçbir
proxy çekirdeği olmadan taşır; DoQ, DoH3, FakeIP ve istemci alt ağı proxy çekirdeğini gerektirir.

WayHop'un kendi istekleri (liste indirmeleri, güncellemeler, DuckDNS, Telegram botu) de router'ın
DNS'ini kullanır. Yanıt gelmediğinde WayHop bu adları HTTPS üzerinden 1.1.1.1, 8.8.8.8 veya 9.9.9.9
adreslerinde arar; ağdaki cihazlar bundan etkilenmez.

## Yük devretme grupları, sağlık ve tanılama

Trafiği ister çekirdek ister sing-box taşısın, grupların çıkışını WayHop servisi seçer; bir gözetmen
de proxy çekirdeğini başlatır ve çökmeden sonra, giderek uzayan aralıklarla yeniden başlatır. Sağlık
izleme her çıkış için gecikmeyi, başarı oranını ve geçiş geçmişini kaydeder; grubun kartı hangi
üyenin neden kullanıldığını söyler. KeeneticOS'ta yerleşik bir WireGuard veya AmneziaWG bağlantısı
kendi sunucusuna başka tüneller üzerinden de ulaşabilir (kartındaki *Sunucuya giden yol*): bu yol
çalışmazsa WayHop bağlantıyı sıradakine geçirir ve doğrudan yolu yalnızca hiçbiri çalışmadığında ve
hiçbir kill switch bunu yasaklamadığında kullanır. Çalışmayı sürdüren ama performansı düşen bir
proxy çekirdeği bir zamanlamaya göre de yeniden başlatılabilir (Ayarlar → Güvenilirlik: her gün
belirli bir saatte veya N saatte bir; yeniden başlatma etkin bağlantıları kopardığı için varsayılan
olarak kapalıdır).

Tanılama, router'ın üzerinde bir dizi test çalıştırır: ping, traceroute, DNS çözümleme ve sızıntı
denetimleri, IPv6 sızıntısı (tüneller yalnızca IPv4'tür, bu yüzden çalışan bir genel IPv6 sessizce
onların dışından geçebilir), uzak bir sunucunun HTTP `Date` başlığından okunan saat sapması (NTP
çoğu zaman engellidir), sunuculara erişilebilirlik, çekirdek düzleminin ve akış boşaltmanın durumu
ve `sing-box check` ile yapılandırma doğrulaması. *Her çıkış üzerinden hizmetler* satırı, WAN ve her
tünel ve grup üzerinden internetin o çıkışı hangi ülkede gösterdiğini ve orada ChatGPT, Claude ve
YouTube Premium'un çalışıp çalışmadığını sorar. Hiçbir şey ölçemeyen bir denetim `n/a` bildirir ve
başarılı sayılmaz. Ayrıca hassas bilgileri gizlenmiş bir destek paketi ve `GET /metrics` adresinde
Prometheus metrikleri vardır.

## Telegram botu

Kendi oluşturduğunuz bir bot telefonunuzda yanıt verir: router'ın durumu, çıkışları ve yük devretme
günlüğü, olduğu anda gelen uyarılar ve birkaç denetim. Router, Bot API'yi uzun yoklama (long
polling) ile sorgular; bu yüzden Telegram için dinleyen bir şey yoktur ve hiçbir port açılmaz.
Telegram'a erişilemeyen yerlerde botun kendi API trafiği tünellerinizden birinden çıkabilir veya
sizin barındırdığınız bir Bot API sunucusuna gidebilir.

**Ayarlar → Telegram botu** bölümünde kurun:

1. [@BotFather](https://t.me/BotFather) ile bir bot oluşturun ve belirtecini (token) yapıştırın.
   Belirteç yalnızca yazılabilir: panel onu bir daha göstermez ve siz yeniden yazmadıkça farklı bir
   Bot API sunucusuna gönderilmez.
2. Her sohbeti tek kullanımlık bir kodla veya onun QR koduyla **Sahip**, **İzleyici** veya
   **Yalnızca uyarılar** olarak eşleştirin. Bir grup izleyici veya uyarı kanalı olabilir, asla sahip
   olamaz. Bota yazan başka herkes reddedilir (en fazla on dakikada bir yanıtla) ve bir gün boyunca
   panelde listelenir (bellekte, son yirmi kişi); dilerseniz oradan erişim verebilirsiniz.

**Neleri yanıtlar.** `/status` (kaynağı sürekli hata veren bir yönlendirme listesini de adıyla
belirtir: böyle bir listede yalnızca en son aldığı içerik vardır, hiç yüklenmediyse hiçbir şey
yoktur), `/exits` (her çıkışın kartında *Test now*, yani "şimdi dene" düğmesi vardır), `/events`,
son 24 saat için `/summary`, `/route youtube.com` (bir sitenin izlediği kural ve çıkış ile ona açık
etkin bağlantılar), `/devices` (ağda kimlerin olduğu ve şu anda hattı kimin kullandığı), `/diag`,
`/ping` ve `/dns`. Her sohbet için ayrı seçilmek üzere İngilizce, Rusça ve Ukraynaca konuşur.

**Uyarılar.** Bir çıkışın devre dışı kalması ve geri gelmesi (düzelme bildirimi, kesinti bildirimine
yanıt olarak gelir), bir grubun çıkış değiştirmesi, internet çıkışında internet olmaması,
sing-box'ın çökmesi, korunmayı veya geri alınmayı bekleyen bir deneme uygulaması, router'ın
kesintiden sonra geri gelmesi, belleğin azalması, bir WayHop güncellemesi. Art arda gelen hatalar
tek bir iletide toplanır; sessiz saatler bekleyebilecek olanları tutar ve sonrasında özetler;
`/mute` bir sohbeti bir saatliğine susturur, kritik uyarılar hariç; her sohbet istediği türleri
`/alerts` içinde açar. Seçtiğiniz saatte gelen günlük özet isteğe bağlıdır.

**Sahipler** ayrıca geri sayım sürerken bir deneme uygulamasını sohbetten koruyabilir veya geri
alabilir, kayıtlı değişiklikleri deneme olarak uygulayabilir, yönlendirme listelerini ve aboneliği
yenileyebilir, yedek dosyası alabilir, WayHop'u yeniden başlatabilir ve bir güncelleme kurabilir.
Uygulama, yeniden başlatma, güncelleme ve yedek gönderme önce süresi dolan bir düğmeyle onay ister;
yenileme ise yeni içeriği yalnızca bir sonraki uygulamaya kadar hazırda bekletir.

**WayHop'u sohbetten kurmak.** Bir sahip, bota bir `.conf` dosyası, bağlantı linki, abonelik adresi veya
bir QR kodun fotoğrafını gönderebilir. Bot, içindekileri anahtarlar olmadan gösterir, anahtarları taşıyan
mesajı siler ve düğmeye bastığınızda bağlantıyı ekler. `/setup` boş bir yönlendiriciyi adım adım çalışır
hale getirir; `/settings` bağlantıları, listeleri, grupları, DNS'i ve bileşenleri açar; "youtube.com neden
açılmıyor?" sorusuna nedenini söyler ve bir düzeltme önerir. Değişiklikler panelde olduğu gibi
uygulanmayı bekler. Panelde bir **Değişiklikler için PIN** belirleyin: silme, korumayı zayıflatma ve yedek
gönderme her seferinde bu PIN'i sorar. Parola, HTTPS, botun jetonu ve sohbetleri yalnızca panelde değişir.
Bota yalnızca durum ve bakımı bırakmak için **Sahipler ayarları değiştirebilir** kutusunun işaretini
kaldırın.

`/speed`, sağlayıcının hattını, testin kullandığı sitenin WayHop üzerinden izlediği rotayla ya da
kartından seçilen tek bir WireGuard veya AmneziaWG tüneliyle karşılaştırır; test o tünele bağlanır,
böylece kimsenin trafiği başka yere taşınmaz. Testin sitesi kendi kuralı yüzünden veya kuralı
olmayan siteler doğrudan çıktığı için zaten doğrudan çıkacaksa, hattı iki kez ölçmek yerine
hangisinin geçerli olduğunu söyler. Hattı ölçen bağlantılar aslında bir tünelden çıktıysa sonuç o
tünel olarak bildirilir; yanıt vermeyen bir yol ise 8 saniye sonra "yanıt yok" olarak görünür.

## Erişim ve güvenlik

**WayHop bir LAN yönetim panelidir ve siz ona bir sertifika verene kadar şifresiz HTTP üzerinden
sunulur** (Ayarlar > Hesap > Panel için HTTPS: kendi sertifikanız veya bir DuckDNS adı üzerinden
ücretsiz bir sertifika). Ondan sonra aynı port HTTPS'e de yanıt verir.

> [!IMPORTANT]
> Paneli internete açmayın. Router'a bir VPN üzerinden erişin veya paneli TLS'i sonlandıran ve
> kimlik doğrulayan bir ters proxy'nin arkasına koyun. Şifresiz HTTP'de trafiği taşıyan herkes
> parolayı okuyabilir; API de anahtarları ve kimlik bilgilerini düzenlenmeleri için kendi arayüzüne
> döndürür.

Bu sınırın içinde:

- **Yönetici hesabı.** `/api/auth/status`, `/api/auth/setup`, `/api/auth/login`, `GET /api/health`
  ve statik dosyalar dışındaki her yol bir oturum gerektirir. Oturumlar 30 dakika hareketsizlikten
  sonra veya toplam 12 saatte sona erer; çerez `HttpOnly` ve `SameSite=Strict` özelliklerini taşır;
  değişiklik yapan istekler oturumun CSRF belirtecini de bir başlıkta taşımalıdır. Bir adresten on
  dakika içinde yapılan beş başarısız oturum açma denemesi o adresi beş dakika boyunca kilitler.
  Parolalar Argon2id ile özetlenir (16 MiB, 2 geçiş).
- **İzin verilen ana makineler listesi, varsayılan olarak açık.** Bir istek, bu makinenin gerçekten
  yanıt verdiği bir `Host` taşımalıdır: arayüz adreslerinden biri, loopback veya ana makine adı.
  `allowed_hosts` bu temelin yerine geçmez, ona kayıt ekler; bu yüzden hatalı bir liste sizi
  dışarıda bırakamaz. Bu, aynı kaynak denetiminin sağlayamadığı DNS rebinding savunmasıdır.
- **Router'ın kendisindeki bir ters proxy** (Keenetic'in KeenDNS HTTPS erişimi, Entware'deki bir
  nginx) panele loopback üzerinden bağlanır ve onu internete açar; bu yüzden onun üzerinden erişim
  **varsayılan olarak kapalıdır**: böyle bir proxy'nin ilettiği her istek reddedilir. Yerel ağdan
  Ayarlar > Güvenlik > "Bu yönlendiricideki bir proxy üzerinden erişime izin ver (KeenDNS)"
  seçeneğini açın ve proxy'nin alan adını panelin açıldığı adreslere ekleyin. Bundan sonra başarısız
  oturum açmalar ziyaretçi başına sayılır (son `X-Forwarded-For` adresi), iletilen bir istek hiçbir
  zaman router üzerinde yapılmış sayılmaz (ilk kurulum yine başlangıçtan 30 dakika sonra kapanır) ve
  proxy `X-Forwarded-Proto: https` bildirdiğinde oturum çerezi `Secure` olur. KeenDNS HTTPS ekler
  ama kendine ait bir oturum açma adımı eklemez: tek engel panelin parolasıdır.
- **SSRF koruması.** Abonelik indirmeleri ve TLS denemesi loopback, özel, CGNAT ve bağlantı yerel
  adreslerine (`169.254.169.254` dahil) bağlanmayı reddeder ve NAT64 / 6to4 içine gömülü IPv4'ü
  çözer; böylece bir ana makine adı, iç ağdaki bir hedefi denetimden gizlice geçiremez.
- **Güvenlik başlıkları.**
  `Content-Security-Policy: script-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`,
  ayrıca `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` ve
  `Referrer-Policy: no-referrer`.
- **Kaynak sınırları.** İstek gövdeleri 16 MiB ile ve iki dakikalık okuma süresiyle sınırlıdır;
  servis, toplu bir içe aktarmanın bellek yetersizliği nedeniyle sonlandırılmasına yol açmaması için
  router'ın RAM'ine göre esnek bir bellek sınırı belirler.

Geliştirme için bir `--dev-no-auth` seçeneği vardır. Yalnızca bir süreç seçeneğidir (`config.json`
içindeki hiçbir şey onu ayarlayamaz, bu yüzden yeniden başlatmadan sonra kimlik doğrulama her zaman
geri gelir) ve servis, onu kullanan her başlangıçta günlüğe bir `SECURITY:` satırı yazar. Bir
router'ı bununla çalıştırmayın.

## Sınırlamalar

- Panele yerleşik uzaktan erişim yoktur; [Telegram botu](#telegram-botu) dışarıdan durumu, uyarıları
  ve birkaç denetimi karşılar.
- `fast` modunda bir alan adı listesi yalnızca router'daki `dnsmasq`'ın çözdüğü adlarla eşleşir;
  ağınızdaki uygulamalar adları kendi şifreli DNS'leri üzerinden soruyorsa `hybrid` veya `tun`
  kullanın.
- `amneziawg-go`'nun özgün projede hazır derlenmiş sürümleri yoktur; WayHop'un kendi sürümleri ve
  paket deposu her router mimarisi için bir derleme içerir. Sürekli trafik altında paket
  arabelleklerini elinde tutar; WayHop bunları router'ın RAM'ine göre sınırlar: bir test düzeneğinde
  en yüksek değer 128 MB'ın altındaki RAM'de yaklaşık 28 MiB, 256 MB'ın altında 33-39 MiB, üzerinde
  ise yaklaşık 75 MiB oldu (yama olmadan 1 GiB'ı aştı). Bundan çok daha aşağı inemez; bu yüzden
  64-128 MB'lık bir router'da çekirdek modülünü tercih edin. Bir bağlantı, ayarları router'ın kendi
  AmneziaWG'sinden daha yenisini gerektirdiğinde otomatik olarak, düzenleyicisinde "AmneziaWG
  motoru" amneziawg-go olarak ayarlandığında ise her zaman onun üzerinde çalışır.
- ARMv6, ARMv5 ve 32 bit x86 desteklenmez.
- Root gereklidir: kurulum programı sistem dizinlerine yazar ve çekirdek yönlendirme kuralları
  kurar.
- Eklenti kataloğu ve IPTV modülü bu derlemenin parçası değildir.

## Kaynaktan derleme

Go 1.26 veya daha yenisi gerekir (CI, Go 1.27.5 ile derler). Arayüz ikili dosyaya gömülüdür, bu
yüzden arayüzdeki bir değişiklik yeniden derleme gerektirir.

```powershell
./build.ps1            # Windows: tüm mimarileri derler ve dist\ içine paketler
```
```sh
make package           # aynısı, bir Unix derleme makinesinde
```

Tek bir mimariyi elle derlemek için:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
  -ldflags "-s -w -X wayhop/internal/version.Version=0.6.8" \
  -o wayhop-arm64 ./cmd/wayhop
```

Paneli yapay verilerle ve sing-box olmadan yerel olarak çalıştırın. Durum bilgisi geçici, atılabilir
bir dizine yazılır ve loopback üzerindeki bir gösterim oturum açma ekranını atlar:

```sh
go run ./cmd/wayhop --demo --listen 127.0.0.1:8088
```

Bir ayrıştırıcıyı router olmadan denetlemek için tek seferlik üç komut satırı yardımcısı vardır:
`wayhop import <link>` ayrıştırılan sunucuyu JSON olarak yazdırır, `wayhop gen <link>` üreteceği
sing-box yapılandırmasını yazdırır, `wayhop gen-profile <profile.json> [tun]` ise `sing-box check`
çevrimdışı doğrulayabilsin diye kayıtlı bir profilin tamamından yapılandırma üretir.

CI, `go vet` ve `go test -race` çalıştırır, üretilen yapılandırmaları iki sing-box sürümüyle
denetler ve her push'ta tüm router mimarileri için çapraz derleme yapar. Bir `v*` etiketi ayrıca
mimari başına tar arşivleri, `.ipk` ve `.apk` paketleri, `SHA256SUMS.txt` ve imzasıyla bir sürüm
yayımlar.

## Katkı ve lisans

Sorun kayıtları ve pull request'ler memnuniyetle karşılanır. Temel yapı protokolden bağımsızdır:
yeni bir protokol eklemek `model` → `importer` → `generator` → `exporter` zincirini etkiler,
doğrulama ise genel kalır.

**Sorun bildirme.** Hatalar ve sorular [sorun kayıtlarına](../../../issues) yazılır.
**Tanılama → Sorun bildir** dosyasını ekleyin: yönlendiriciyi ve ürün yazılımını, neyin çalışmadığını
ve günlüğün sonunu içerir; anahtarlar, bağlantı adresleri, genel adresler ve site adları değiştirilmiştir.
Güvenliği
etkileyen her şey için (oturum açmadan içeri girmenin bir yolu, tünelden geçmesi gereken trafiğin
sızması, panelin sakladığı anahtarlarla ilgili herhangi bir şey) herkese açık bir kayıt yerine bir
[güvenlik bildirimi](../../../security/advisories/new) açın; böylece sorun açıklanmadan önce
düzeltilebilir.

[MIT Lisansı](../LICENSE) ile lisanslanmıştır. Yönettiği MIT/Apache lisanslı çekirdekler üzerine
kuruludur: sing-box ve amneziawg-go. Sürüm geçmişi için [değişiklik günlüğüne](../CHANGELOG.md)
bakın.
