# Cable Engine kullanım kılavuzu

Bu belge operatör kılavuzudur: ne çalıştırılır, ne olur ve bunun kanıtı nasıl görülür.
Tasarım gerekçeleri [DESIGN.md](../DESIGN.md), sürüm geçmişi [CHANGELOG.md](../CHANGELOG.md).

---

## 1. Gereksinimler

| | |
|---|---|
| İşletim sistemi | Windows 10 1809+ veya Windows 11, x64 |
| Yetki | TUN adaptörü, rotalar, güvenlik duvarı ve DNS için yönetici |
| Çalışma zamanı | .NET Framework 4.8 (kutuda) — SDK, NuGet, Python yok |
| Ek dosya | `cable.exe` yanında `wintun.dll`, ya da `--wintun <yol>` |

Bir kez derle:

```bat
build.ps1                 :: dist\cable.exe
build.ps1 -Selftest       :: derle + 76 vektör testi
```

Ürün `dist\cable.exe` + `wintun.dll` ikilisinden oluşur; başka bağımlılığı yoktur.

CLI varsayılan olarak Türkçe konuşur. Her komuta `--lang en` (ya da `CABLE_LANG=en`) ekleyerek
operatör çıktısını İngilizceye alabilirsin; vektör paketi kontrol adlarını yine Türkçe yazar.

---

## 2. İlk çalıştırma: süreç bazlı bölünmüş tünel

```bat
cable.exe --run --mode auto --scope Discord.exe --hold 60
```

Sırayla ne olur:

1. `auto`, WARP uçlarını sınar; hiçbiri yanıt vermezse `dpi` moduna düşer.
2. `Cable` adaptörü `172.20.0.1/30` ile açılır; `0.0.0.0/1` ve `128.0.0.0/1` bu adaptöre bakar.
3. `Discord.exe` bağlantıları TUN'dan alınır, `TcpStack` ile yerelde sonlandırılır, modun
   dialer'ından dışarı çıkar.
4. Kalan her şey normal rotada ve gerçek IP'de kalır.

İkinci bir pencerede doğrula:

```bat
curl.exe https://discord.com/api/v9/gateway     :: tünelden 200
curl.exe https://api.ipify.org                  :: gerçek IP (kapsam dışı)
nslookup discord.com 1.1.1.1                    :: zehirlenmemiş gerçek adres
```

`--hold 60` tüneli bir dakika ayakta tutar; verilmezse `--run` tek bir sabitlenmiş HTTP
isteği yapıp çıkar.

> `--run` ve kabul betikleri rota tablosunu devralır. Önce diğer tünel ürünlerini durdur
> (`test\takeover.ps1 -Stop`, geri almak için `-Restore`).

---

## 3. Kapsam: ne tünele girer

Kurallar bu sırayla değerlendirilir:

1. `allApps` — özel adresler hariç her şey.
2. Alan adı soneki — motorun kendi çözdüğü DNS yanıtından (ya da gördüğü TLS SNI'dan).
3. Süreç imza adı — Windows TCP/UDP sahiplik tablosundan, yani bağlantıyı açan dosyadan.
4. Çalıştırılabilir yol öneki — `scope.json` içindeki `pathRegexes`, düz önek olarak.
5. Hiçbiri: doğrudan, gerçek hatta.

NestOfNET'in `scope.json`'u doğrudan okunur:

```json
{
  "allApps": false,
  "processNames": ["Discord.exe", "brave.exe"],
  "domainSuffixes": ["discord.com", "discord.gg"],
  "pathRegexes": ["C:\\\\Program Files\\\\BraveSoftware\\\\"]
}
```

Tüneli yeniden başlatmadan canlı değişiklik:

```bat
curl -s -X POST http://127.0.0.1:9098/v1/command ^
  -H "Content-Type: application/json" ^
  -d "{\"action\":\"set-scope\",\"processes\":\"Discord.exe,curl.exe\",\"domains\":\"discord.com\"}"
```

---

## 4. Modlar

| Mod | Ne yapar | IP gizlenir | Ne zaman |
|---|---|---|---|
| `warp` | sıfırdan yazılmış WireGuard, Cloudflare WARP | evet | hattın WARP'a izin veriyorsa |
| `dpi` | TLS ClientHello'yu SNI ortasından iki kayda böler, sürücü yok | hayır | WARP engelliyse (bazı TR ISP'leri) |
| `auto` | WARP'ı sınar, olmazsa `dpi` | — | varsayılan |

`dpi` ada dayalı filtreyi atlatır, adresi gizlemez. Adres gizlenmeli ve WARP engelliyse
çıkış (outbound) kullan.

---

## 5. Kendi sunucun (çıkışlar)

Yakalama tarafı hiç değişmez; yalnız internet bacağı değişir.

| URI | Dialer |
|---|---|
| `direct://` | fiziksel NIC, tünel yok |
| `dpi://` | süreç içi TLS parçalayıcı |
| `warp://` | WARP'a WireGuard |
| `socks5://kullanici:sifre@host:1080` | SOCKS5, RFC 1928 + 1929; alan adı hedefi yerelde çözülmez |
| `http://kullanici:sifre@host:8080` | HTTP CONNECT, isteğe bağlı Basic kimlik |
| `vless://uuid@host:443?security=tls&sni=host&insecure=0` | VLESS/TCP, isteğe bağlı TLS |

```bat
cable.exe --run --scope Discord.exe --outbound "socks5://127.0.0.1:1080"
cable.exe --run --scope Discord.exe --outbound "vless://UUID@sunucu:443?security=tls&sni=sunucu"
```

Birden çok çıkış yedek zinciri oluşturur — sırayla denenir, ilk başarılı olan kazanır:

```bat
cable.exe --outbound "socks5://127.0.0.1:1080" --outbound "vless://UUID@yedek:443?security=tls"
cable.exe --outbound-file outbounds.txt
```

`outbounds.txt` satır başına bir URI alır; isteğe bağlı `ad | uri` ve `#` yorumu destekler.
Dosyanın tamamı base64 ise (abonelik bağlantısının döndürdüğü biçim) önce çözülür:

```
# yedekli profil
ev | socks5://127.0.0.1:1080
sunucu | vless://UUID@203.0.113.10:443?security=tls&sni=example.com
```

Tek bir çıkışı TUN, rota ve yönetici hakkı olmadan kanıtla:

```bat
cable.exe --egress-test "socks5://127.0.0.1:1080" --target 127.0.0.1:9001
cable.exe --egress-test "socks5://127.0.0.1:1080" --fallback "vless://UUID@yedek:443?security=tls" --target 127.0.0.1:9001
```

REALITY ve WebSocket sessizce yorumlanmaz, açık hata verir: yarım uygulama şifreli görünür
ve şifreli olmaz.

---

## 6. IPv6

| Bayrak | Davranış |
|---|---|
| `--ipv6 off` (varsayılan) | v6 yakalanmaz; v6 trafiği gerçek hattı kullanır |
| `--ipv6 block` | `::/1` ve `8000::/1` TUN'a gider; her v6 paketi TCP RST veya ICMPv6 port unreachable ile yanıtlanır |
| `--ipv6 tunnel` | v6 TCP sonlandırıcıya, v6 UDP relay'e gider |

```bat
cable.exe --run --scope Discord.exe --ipv6 block     :: hızlı başarısız, sızıntı yok
cable.exe --run --scope Discord.exe --ipv6 tunnel    :: gerçek v6 tünelden
```

Kontrol:

```bat
cable.exe --status | findstr v6
```

- Blok modunda `v6Rejected`, tünel modunda `v6Tunneled` artar.
- WARP, hesapta v6 adresi (`addressV6`) varsa v6 taşır; yoksa o akış reddedilir, sızdırılmaz.
  Geliştirme hattında WARP'a ulaşılamadığı için bu yarı sentetik olarak kanıtlandı
  (`--selftest`, "warp6" kontrolleri).
- Tünel modu dışarı çıkmak için v6 taşıyan bir hat ister; yerel yarı `--selftest` ve
  `test\ipv6.ps1` ile kanıtlanır.

---

## 7. Fail-closed

```bat
cable.exe --run --scope Discord.exe --fail-closed
```

Tünel açıkken kapsam içi her program **fiziksel** arayüzde `Cable-Block-*` adlı kuralla
bloklanır; tek yol TUN kalır. Motorun kendi ikilisi muaftır, yoksa dialer'ı da bloklanır.

- Temiz kapanış kuralları kaldırır.
- Çökme (`kill -9`, elektrik kesintisi) kuralları bırakır — istenen davranış budur:
  uygulama gerçek hatta dönemez.
- Sonraki açılış eski kuralları siler, sonra kendi kurallarını kurar.
- Elle temizlik gerekirse:

```powershell
Get-NetFirewallRule -DisplayName 'Cable-Block-*' | Remove-NetFirewallRule
```

---

## 8. Host modu ve kontrol API'si

GUI/telefon entegrasyonu motoru host olarak çalıştırır:

```bat
cable.exe --host --port 9098 --token <jeton> --scope-file scope.json --adapter Cable
```

Loopback JSON API'si (jeton varsa `X-Cable-Token` gönderilir):

| Yöntem | Yol | Gövde / yanıt |
|---|---|---|
| GET | `/v1/status` | mod, çıkış, TUN, akışlar, paketler, baytlar, hızlar, 60 noktalık geçmiş, gecikme, uygulama bazlı trafik, `v6Rejected`, `v6Tunneled`, `failClosed`, `build` |
| GET | `/v1/events` | son 50 günlük satırı |
| POST | `/v1/command` | `{"action":"connect","mode":"auto"}` · `{"action":"disconnect"}` · `{"action":"set-mode","mode":"warp"}` · `{"action":"set-scope","processes":"...","domains":"...","allApps":false}` · `{"action":"shutdown"}` |

```bat
curl -s -X POST http://127.0.0.1:9098/v1/command -d "{\"action\":\"connect\",\"mode\":\"auto\"}"
curl -s http://127.0.0.1:9098/v1/status
```

`cable.exe --status --port 9098` aynı JSON'u terminale yazar.

---

## 9. sing-box uyumluluğu

Eski uygulamalar tek dosya değiştirdiği için motor onların ürettiği alt kümeyi konuşur:

```bat
cable.exe run -c config.json      :: TUN inbound + WireGuard endpoint + DoH + kurallar
cable.exe check -c config.json    :: doğrula, sistem değişmez
cable.exe version
```

Desteklenen: `tun` inbound, `wireguard` endpoint (adres, özel anahtar, peer, `reserved`,
keepalive), DoH DNS, `domain_suffix` / `process_name` / `process_path_regex` kuralları,
`final`. Geri kalanı açık hatayla reddedilir — sessizce yok sayılan seçenek, başlamayan
kurulumdan daha kötüdür.

---

## 10. Tanı komutları

| Komut | Ne sorar |
|---|---|
| `--selftest` | kripto, TCP ve IPv6 vektörleri hâlâ geçiyor mu? (ağ gerekmez) |
| `--egress-test <uri> --target host:port` | bu çıkış uçtan uca bayt taşıyor mu? |
| `--dns-test <ad> [--repeat N] [--parallel N] [--cold]` | DoH çözüyor mu, ne kadar hızlı? |
| `--udp-test <host> <port>` | UDP akışı yaşıyor mu (STUN)? |
| `--tun-test` | adaptör, adres, rota ve yakalama kanıtı |
| `--dpi-test --full` | sabit hedefle tam veri düzlemi |
| `--probe [--json] [--limit N] [--ports 2408,500]` | hangi WARP uçları yanıt veriyor (süreç doğurmadan) |
| `--wgtest <host:port> <peerKey> [--echo]` | bağımsız eşe karşı WireGuard el sıkışması |
| `--bench [--seconds N]` | AEAD hızı |
| `--status [--port N]` | çalışan host'un JSON'u |

Çıkış kodları: `0` ok, `1` test başarısız, `2` kullanım, `7` çalışma zamanı hatası.

---

## 11. Test betikleri

| Betik | Gereksinim | Ne kanıtlar |
|---|---|---|
| `test\egress.ps1` | hiçbir şey (loopback, yönetici yok) | SOCKS5/HTTP/VLESS, zincir, dosya içe aktarma, 12 kontrol |
| `test\ipv6.ps1` | yönetici + wintun | v6 yakalama rotaları, paketlerin yığına gelmesi, hızlı ret |
| `test\leaks.ps1` | yönetici + wintun | v6 sızmıyor; kapanışta rotalar gidiyor |
| `test\killswitch.ps1` | yönetici + wintun | kurallar `kill -9` sonrası duruyor, temizlik hattı geri veriyor |
| `test\acceptance.ps1` | yönetici + canlı hat | 10 kontrollük ürün matrisi |
| `test\soak.ps1`, `test\soak-long.ps1` | yönetici + canlı hat | uzun süreli kararlılık |

```bat
powershell -ExecutionPolicy Bypass -File test\egress.ps1
```

---

## 12. Sorun giderme

| Belirti | Olası neden | Çözüm |
|---|---|---|
| `tünel adresi bağlanamadı (DAD?)` | `wintun.dll` yok veya engelli | imzalı DLL'i exe yanına koy, `--wintun` ver, AV'yi kontrol et |
| `fiziksel ağ arayüzü bulunamadı` | ağ geçidi olan NIC yok (yalnız VPN, ölçümlü adaptör) | önce normal arayüzü bağla |
| Discord çalışıyor, tarayıcı çalışmıyor | tarayıcı kapsamda değil | `chrome.exe`/`brave.exe` veya alan adı kuralı ekle |
| `auto` `dpi` seçiyor | hattın WARP'a izin vermiyor | beklenen; `dpi` ya da çıkış kullan |
| Çökme sonrası hiçbir şey çalışmıyor | bayat `/1` rotaları | motoru yeniden başlat (temizler) ya da elle kaldır |
| v6 siteleri açılmıyor | `--ipv6 block` (tasarım) veya WARP modu | `--ipv6 tunnel` kullan ya da reddi kabul et |
| Kapsam içi uygulama hiç çıkamıyor | `--fail-closed` kuralları kalmış | `Get-NetFirewallRule -DisplayName 'Cable-Block-*' \| Remove-NetFirewallRule` |
| `--egress-test` HTTP 000 | yanlış UUID/şifre veya sunucu kapalı | aynı URI'yi satıcı istemcisinde dene |

Sert kapanış sonrası temizlik (yönetici):

```powershell
Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1') } | Remove-NetRoute -Confirm:$false
Get-NetRoute -AddressFamily IPv6 | Where-Object { $_.DestinationPrefix -in @('::/1','8000::/1') } | Remove-NetRoute -Confirm:$false
Get-NetFirewallRule -DisplayName 'Cable-Block-*' | Remove-NetFirewallRule
```

---

## 13. Dosya haritası

| Yol | İçerik |
|---|---|
| `src/Wg` | BLAKE2s, HMAC/HKDF, ChaCha20-Poly1305, X25519, Noise, WireGuard taşıma |
| `src/Tun` | wintun P/Invoke, oturum, MTU |
| `src/Tcp` | tel formatı, sonlandırıcı durum makinesi, çevrimdışı test |
| `src/Net` | IPv4/IPv6, rotalar, dialer'lar, SOCKS5/HTTP/VLESS, kill switch, UDP relay |
| `src/Dns` | DNS tel formatı, DoH çözümleyici |
| `src/Engine` | profil, kapsam, telemetri, yaşam döngüsü |
| `src/Host` | loopback JSON kontrol host'u |
| `test/` | kabul, sızıntı, kill switch, IPv6, egress matrisleri, Python eşler |
| `docs/images` | README'de kullanılan diyagram ve terminal görüntüleri |
