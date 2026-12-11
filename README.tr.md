# Cable Engine

Türkçe | **[English](README.md)**

![lisans](https://img.shields.io/badge/license-MIT-blue)
![platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-lightgrey)
![testler](https://img.shields.io/badge/tests-76%2F76-brightgreen)

**Windows için sıfırdan C# ile yazılmış tünel/veri düzlemi motoru.** NestOfNET içindeki
sing-box'ın yerini alır ve tek başına da çalışır: tek yürütülebilir dosya ve imzalı wintun
sürücüsü; indirme yok, config dosyası yok, başka üçüncü taraf ikili yok.

**2.0.0** · MIT · Windows 10 1809+ / 11 (x64) · .NET Framework 4.8 · SDK yok, NuGet yok, Python yok.

```
Cable Engine --run --mode dpi --scope curl.exe
  curl https://discord.com/api/v9/gateway   -> HTTP 200 · 126 ms
  nslookup discord.com 1.1.1.1              -> 162.159.137.232  (zehirleme atlatıldı)
  Discord istemcisi (gerçek, D:\Discord)    -> [GatewaySocket] [CONNECTED]
```

> **2.0.0'da yeni:** kendi sunucun (SOCKS5 · HTTP CONNECT · VLESS/TLS), yedek zinciri ve profil
> dosyası, IPv6 yakalama/tünel modu ve fail-closed kill switch.

![Mimari](docs/images/architecture.svg)

---

## 1. Ne işe yarar?

NestOfNET veri düzlemi olarak **sing-box** kullanıyordu. Çalışıyordu, ama bedeli vardı: ilk
bağlantıda 33 MB indirme, MIT projenin içinde GPL-3.0 kod, her bağlantıda JSON config ve
`sing-box check` için süreç doğurma, trafik için ikinci portta Clash API, antivirüsün sevmediği
imzalanamaz üçüncü taraf ikili.

Cable Engine aynı işi bu depodan derlenen tek bir ~200 KB'lık dosyayla yapar. Amaç hiçbir zaman
"bir VPN" değildi: amaç **bölünmüş tünel** — yalnız listelediğin süreçler ve alan adları tünelden
geçer, geri kalan her şey normal hatta ve gerçek IP'sinde kalır.

## 2. Neler yapıyor?

- **Süreç ve alan adı bazlı bölünmüş tünel.** Windows sahiplik tabloları yakalanan bağlantıyı
  açan görüntüye kadar geri götürür; alan adı kuralları DNS yanıtlarını ve TLS SNI'ı eşler.
- **İki yakalama modu** — `dpi` TLS ClientHello'yu SNI ortasından böler (ada dayalı filtreyi
  atlatır, sürücü yok, IP görünür); `warp` sıfırdan yazılmış WireGuard istemcisiyle Cloudflare
  WARP'a gider (IP gizlenir).
- **Kendi sunucun.** SOCKS5, HTTP CONNECT ve VLESS (TCP/TLS); yedek zinciri ve profil dosyası
  (ya da base64 abonelik bloğu) ile birden çok sunucu.
- **Sızıntısız IPv6.** `--ipv6 block` v6'yı yakalar, RST/ICMPv6 ile reddeder; `--ipv6 tunnel`
  v6 TCP ve UDP'yi tünelden taşır — hesapta v6 adresi varsa WARP içinde de.
- **Fail-closed.** `--fail-closed` kapsam içi her programı fiziksel arayüzde bloklar; motor
  çökse bile uygulama gerçek hatta dönemez.
- **Zehirlenemeyen DNS.** UDP/53 kaçırılır, **tünelin içinden** DoH ile çözülür, TTL önbelleği
  tutulur ve cevaplar etiketlenir.
- **Kendi telemetrisi ve loopback JSON kontrol API'si** — Clash yok, ikinci port yok.
- **sing-box uyumluluğu**: eski uygulamaların ürettiği alt küme için `sing-box.exe` yerine
  `cable.exe` koymak yeter; config üreticileri, görevler ve GUI aynen çalışır.

## 3. Hızlı başlangıç

```bat
build.ps1                 :: dist\cable.exe
build.ps1 -Selftest       :: derle + 76 vektör testi
```

`wintun.dll` dosyasını `cable.exe` yanına koy (veya `--wintun <yol>` ver), sonra yönetici olarak:

```bat
cable.exe --run --mode auto --scope Discord.exe --hold 60
```

İkinci pencerede doğrula:

```bat
curl.exe https://discord.com/api/v9/gateway     :: tünelden 200
curl.exe https://api.ipify.org                  :: gerçek IP (kapsam dışı)
```

![cable.exe --help](docs/images/help.png)

`cable.exe --help` bütün komutları yazar. CLI varsayılan olarak Türkçe konuşur; `--lang en`
(veya `CABLE_LANG=en`) operatör çıktısını İngilizceye çevirir. Ayrıntılı kılavuz:
[docs/KULLANIM.md](docs/KULLANIM.md).

## 4. Nasıl kullanılır

### Modlar

| Mod | Ne yapar | IP gizlenir | Ne zaman |
|---|---|---|---|
| `warp` | Cloudflare WARP'a WireGuard | evet | hattın WARP'a izin veriyorsa |
| `dpi` | SNI ortasından TLS kayıt bölme | hayır | WARP engelliyse |
| `auto` | WARP'ı sınar, `dpi`'a düşer | — | varsayılan |

### Kapsam

Kurallar sırayla: `allApps` → alan adı soneki → süreç imza adı → yol öneki → doğrudan.
NestOfNET'in `scope.json`'u doğrudan okunur:

```json
{
  "allApps": false,
  "processNames": ["Discord.exe", "brave.exe"],
  "domainSuffixes": ["discord.com"],
  "pathRegexes": ["C:\\\\Program Files\\\\BraveSoftware\\\\"]
}
```

### Kendi sunucun

| URI | Dialer |
|---|---|
| `socks5://kullanici:sifre@host:1080` | SOCKS5 (RFC 1928/1929); alan adı hedefi yerelde çözülmez |
| `http://kullanici:sifre@host:8080` | HTTP CONNECT + isteğe bağlı Basic kimlik |
| `vless://uuid@host:443?security=tls&sni=host` | VLESS/TCP, isteğe bağlı TLS |

```bat
cable.exe --run --scope Discord.exe --outbound "vless://UUID@sunucu:443?security=tls&sni=sunucu"
cable.exe --outbound "socks5://127.0.0.1:1080" --outbound "vless://UUID@yedek:443?security=tls"
cable.exe --outbound-file outbounds.txt
```

Birden çok çıkış yedek zinciridir: sırayla denenir, ilk başarılı olan kazanır. Dosya satır başına
bir URI alır; isteğe bağlı `ad | uri` ve `#` yorumu desteklenir; dosyanın tamamı base64 ise
(abonelik bağlantısı) önce çözülür.

![yedek zinciri](docs/images/chain.png)

Tek çıkışı TUN, rota ve yönetici hakkı olmadan kanıtla:

```bat
cable.exe --egress-test "socks5://127.0.0.1:1080" --target 127.0.0.1:9001
```

REALITY ve WebSocket sessizce yorumlanmaz, açık hata verir: yarım uygulama şifreli görünür ve
şifreli olmaz.

### IPv6

```bat
cable.exe --run --scope Discord.exe --ipv6 block     :: yakala + reddet, sızıntı yok
cable.exe --run --scope Discord.exe --ipv6 tunnel    :: v6 TCP/UDP tünelden
```

`--status` blok modunda `v6Rejected`, tünel modunda `v6Tunneled` gösterir. WARP, hesapta v6 adresi varsa v6 taşır; yoksa akış
reddedilir, sızdırılmaz.

### Fail-closed

```bat
cable.exe --run --scope Discord.exe --fail-closed
```

Kapsam içi programlar fiziksel arayüzde `Cable-Block-*` kurallarıyla bloklanır; tek yol TUN
kalır. Temiz kapanış kuralları kaldırır, çökme bırakır — istenen davranış budur. Acil temizlik:

```powershell
Get-NetFirewallRule -DisplayName 'Cable-Block-*' | Remove-NetFirewallRule
```

### Host modu ve kontrol API'si

```bat
cable.exe --host --port 9098 --token <jeton> --scope-file scope.json
curl -s -X POST http://127.0.0.1:9098/v1/command -d "{\"action\":\"connect\",\"mode\":\"auto\"}"
curl -s http://127.0.0.1:9098/v1/status
```

`GET /v1/status`, `GET /v1/events`, `POST /v1/command` (`connect`, `disconnect`, `set-mode`,
`set-scope`, `shutdown`). Yalnız loopback, isteğe bağlı `X-Cable-Token`.

### sing-box uyumluluğu

```bat
cable.exe run -c config.json      :: TUN inbound + WireGuard endpoint + DoH + kurallar
cable.exe check -c config.json    :: doğrula, sistem değişmez
cable.exe version
```

## 5. Doğrulama

Aşağıdakilerin tamamı Windows 11, x64 ve bir Türk ISP hattında ölçüldü.

| Kontrol | Sonuç |
|---|---|
| `--selftest` | **76/76** — RFC 7693/8439/7748 vektörleri, Noise loopback, TLS bölme şekli, DNS tel formatı, TCP durum makinesi, IPv6 TCP/UDP |
| Egress matrisi (`test\egress.ps1`) | **12/12** — SOCKS5 (adres/alan adı/kimlik), HTTP (düz/kimlik), VLESS (TCP/TLS), zincir yedekleme, dosya içe aktarma, iki negatif durum |
| IPv6 tüneli (`test\ipv6.ps1`) | **7/7** — yakalama rotaları, paketlerin yığına gelmesi, hızlı ret, v4 bozulmadı |
| Sızıntı matrisi (`test\leaks.ps1`) | **10/10** — v6 engellendi, DNS zehirleme atlatıldı, artık rota yok |
| Fail-closed (`test\killswitch.ps1`) | **7/7** — kural `kill -9` sonrası duruyor, uygulama gerçek hatta çıkamıyor |
| Kabul matrisi (`test\acceptance.ps1`) | **10/10** — Discord 200, kapsam dışı gerçek IP, RAM 45 MB, boşta CPU %0 |
| Açılış | bağlan'tan canlı tünele **420 ms** |

![selftest](docs/images/selftest.png)

## 6. Derleme ve test

.NET Framework 4.x ile gelen C# derleyicisi yeterlidir:

```bat
build.ps1                 :: dist\cable.exe
build.ps1 -Selftest       :: 76 vektör testi
build.ps1 -Bench          :: AEAD hızı
```

CI (`.github/workflows/ci.yml`) her push'ta derleme, vektör paketi, AEAD tabanı ve egress
matrisini çalıştırır.

```bat
powershell -ExecutionPolicy Bypass -File test\egress.ps1     :: yönetici gerekmez
powershell -ExecutionPolicy Bypass -File test\acceptance.ps1 :: yönetici + canlı hat
```

## 7. Sınırlar

- **WARP modu geliştirme hattında canlı doğrulanamadı**: 12 uç/port kombinasyonu sıfır paket
  döndürdü. WireGuard çekirdeği bağımsız bir eşle doğrulandı.
- **IPv6** bloklanır ya da tünellenir (TCP + UDP); hesapta v6 adresi varsa WARP içinde de.
  WARP v6 yarısı sentetik kanıtlandı: bu hatta ne WARP ne IPv6 var.
- **REALITY, WebSocket ve Hysteria2** yok; sessizce taklit edilmez, reddedilir.
- Tek eş, gelen bağlantı yok, siteler arası roaming yok.
- Windows'a özgü: wintun + `IP_UNICAST_IF` tasarımın parçası.
- `wintun.dll` ikilinin yanına konur (imzalı, izin verici lisans).

## 8. Belgeler

| Belge | İçerik |
|---|---|
| [docs/KULLANIM.md](docs/KULLANIM.md) | operatör kılavuzu: kapsam, modlar, çıkışlar, IPv6, fail-closed, API, sorun giderme |
| [docs/USAGE.md](docs/USAGE.md) | aynı kılavuzun İngilizcesi |
| [DESIGN.md](DESIGN.md) | iki bacağın neden ayrı olduğu, paket yolu, durum makineleri |
| [docs/YOL-HARITASI.md](docs/YOL-HARITASI.md) | geliştirme yol haritası |
| [docs/INTEGRATION.md](docs/INTEGRATION.md) | NestOfNET entegrasyon sözleşmesi |
| [CHANGELOG.md](CHANGELOG.md) | sürüm geçmişi |

## 9. Lisans

MIT. WireGuard (Jason A. Donenfeld'in tescilli markası), Cloudflare veya Discord ile bağlantılı
değildir. Bulunduğun ülkenin yasalarına uygun kullan.
