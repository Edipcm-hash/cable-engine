# Cable Engine

Türkçe | **[English](README.md)**

**Windows için sıfırdan C# ile yazılmış tünel/veri düzlemi motoru.** NestOfNET'in (WarpCord ve
NetCord'un birleşik halefi) içindeki sing-box'ın yerini alır; ama hiçbir uygulamaya bağımlı
olmayan, kendi başına çalışan bir projedir.

Sürüm **2.0.0** · MIT · Windows 10 1809+ / 11 (x64) · .NET Framework 4.8 · SDK yok, NuGet yok,
Python yok, kurulumda indirme yok.

```
Cable Engine --run --mode dpi --scope curl.exe
  curl https://discord.com/api/v9/gateway   -> HTTP 200 · 126 ms
  nslookup discord.com 1.1.1.1              -> 162.159.137.232  (zehirleme atlatıldı)
  Discord istemcisi (gerçek, D:\Discord)    -> [GatewaySocket] [CONNECTED]
```

---

## 1. Ne işe yarar?

NestOfNET veri düzlemi olarak **sing-box** kullanıyordu. Çalışıyordu ama bedeli vardı:

| sing-box sorunu | Cable Engine ne yapıyor |
|---|---|
| İlk bağlantıda 33 MB indirme (açılmış 82 MB) | **indirme yok** — uygulamayla gelen 147 KB'lık `cable.exe` |
| MIT projenin içinde GPL-3.0 kod | **yalnız MIT**, tamamı burada yazıldı, üçüncü taraf ikili yok |
| her bağlantıda JSON config + `sing-box check` için süreç doğurma | tipli profil, config dosyası yok |
| trafik ve "en çok kullanan uygulamalar" için ikinci portta Clash API | aynı süreç kendi telemetrisini veriyor |
| antivirüs ve Smart App Control'ün sevmediği, imzalanamayan üçüncü taraf ikili | kendi derlediğin, imzalanabilir tek yürütülebilir dosya |
| WARP ucu sınamak için aday başına tam bir sing-box süreci | süreç içi sınama, birkaç milisaniye |

Amaç hiçbir zaman "bir VPN" değildi. Amaç **bölünmüş tünel**: yalnız listelediğin süreçler ve alan
adları tünelden geçer, geri kalan her şey normal hattında ve gerçek IP'sinde kalır.

## 2. Neler yapıyor?

- **Süreç ve alan adı bazlı bölünmüş tünel.** Windows'un TCP/UDP sahiplik tabloları, yakalanan
  bağlantıyı açan görüntü yoluna kadar geri götürür; süreç, yol öneki, alan adı veya "her şey"
  kapsamla eşleşiyorsa bağlantı tünellenir.
- **İki çıkış modu**
  - `dpi` — TLS ClientHello **iki TLS kaydına** bölünür, kesim SNI'ın tam ortasındadır, kayıtlar
    3 ms aralıkla gider. ISP filtresi tam bir alan adı görmez; sürücü gerekmez, IP gizlenmez.
  - `warp` — sıfırdan yazılmış **WireGuard** (Noise_IKpsk2, BLAKE2s, ChaCha20-Poly1305, X25519,
    Cloudflare `reserved` baytları, keepalive/rekey) IP paketlerini Cloudflare WARP'a taşır.
- **Zehirlenemeyen DNS.** UDP/53 kaçırılır, **tünelin içinden** DoH ile çözülür, TTL önbelleği
  tutulur ve cevaplar etiketlenir; böylece alan adı kuralı o adrese giden sonraki bağlantıları
  da eşleyebilir.
- **Fail-closed (`--fail-closed`).** Tünel açıkken her kapsam içi programın fiziksel arayüzdeki
  çıkışı güvenlik duvarı kuralıyla bloklanır; tek yolu TUN kalır. Motorun kendi ikilisi muaftır
  (dialer'ı NIC'i kullanır). Motor öldürülürse rotalar gider ama kurallar kalır: uygulama
  gerçek hatta dönemez. Sonraki açılış kuralları (`Cable-Block-*`) yeniler, temiz kapanış
  kaldırır.
- **IPv6 yakalanır, sızmaz.** `--ipv6 block` ile TUN adaptörüne `::/1` ve `8000::/1`
  rotaları ile bir yakalama adresi verilir; her v6 paketi TCP RST veya ICMPv6 port unreachable
  ile yanıtlanır. Kapsam içi uygulama gerçek v6 hattından sessizce çıkamaz: bir saniye içinde
  başarısız olur ve v4'e düşer. `/v1/status` içindeki `v6Rejected` bunları sayar.
- **UDP.** Discord sesi ve QUIC: `warp` modunda WireGuard'a paket NAT, `dpi` modunda akış başına
  fiziksel soket.
- **İnternet bacağında çekirdek TCP.** `warp` modunda uygulamanın TCP'si yerelde sonlandırılır,
  sonra TUN adaptöründeki WARP adresine bağlanan Windows yığını tarafından yeniden açılır.
  Tıkanıklık denetimi, SACK, yeniden gönderim, PMTUD çekirdekte kalır; motor sadece paketleri
  WireGuard'a sokup çıkarır.
- **Kendi telemetrisi.** Saniyelik rx/tx ve 60 noktalık geçmiş, 15 saniyede bir gecikme ölçümü,
  açık bağlantı sayısı, uygulama bazlı trafik, olay günlüğü — Clash API yok.
- **Loopback'te JSON kontrol API'si.** Bir GUI veya betik tüneli başlatabilir, durdurabilir,
  kapsamı değiştirebilir ve izleyebilir.

## 3. Mimari

```
                    TUN adaptörü (wintun, MTU 1280)
  172.20.0.1/30  ── yakalama: uygulamaların paketleri
  WARP /32       ── çıkış: kendi soketlerimiz, kaynak adresten ayırt edilir
        │
        ▼
   PacketPump ──► TcpStack   (SYN-ACK, pencere, RTO, FIN/TIME_WAIT)
        │             └── Relay ──► dialer: frag (TLS bölme) │ direct │ warp
        ├──► UdpRelay   ──► DNS kaçırma (DoH) │ paket NAT │ soket
        └──► WireGuardTunnel  (warp modu, iki yönde iç paketler)
```

| Klasör | İçerik |
|---|---|
| `src/Wg` | BLAKE2s, HMAC/HKDF, ChaCha20-Poly1305, X25519, Noise el sıkışması, taşıma, replay penceresi |
| `src/Tun` | wintun P/Invoke, adaptör/oturum, MTU, LUID↔indeks |
| `src/Tcp` | TCP tel formatı ve sonlandırıcı durum makinesi |
| `src/Net` | IPv4/UDP/TCP kurgu-ayrıştırma, egress akışları, dialer'lar, TLS parçalayıcı, süreç sahibi, rotalar, UDP NAT |
| `src/Dns` | DNS tel formatı ve DoH çözümleyici |
| `src/Engine` | profil, kapsam kuralları, rotalar, telemetri, tünel yaşam döngüsü |
| `src/Host` | loopback JSON kontrol host'u |
| `test/` | kabul matrisi, soak, Python referans uygulamaları, devralma yardımcısı |

### İki bacak

En önemli tasarım kararı: **uygulama bacağı ile internet bacağı ayrı TCP bağlantılarıdır.**
Uygulamanın TCP'sini `TcpStack` yerel bir bağlantıda sonlandırır (RTT ≈ 0, kayıp yok), bu yüzden
basit bir yığın yeter. İnternet bacağını modun dialer'ı açar — WARP'ta çekirdek üzerinden, DPI'da
kendi parçalayıcı dialer'ımızla. Motorun tıkanıklık denetimi yazmamasının nedeni budur.

## 4. Modlar ve kapsam

| Mod | Ne zaman | IP gizlenir | Not |
|---|---|---|---|
| `warp` | Cloudflare WARP yanıt veriyorsa | evet | WireGuard, UDP/ses tünelli |
| `dpi` | WARP engelliyse (bazı Türk ISP'leri) | hayır | TLS kayıt bölme, sürücü yok |
| `auto` | varsayılan | — | WARP uçlarını sınar, olmazsa `dpi`'a düşer |

Kapsam sırası: `allApps` → alan adı soneki → süreç imza adı → çalıştırılabilir yol öneki.
NestOfNET'in `scope.json`'u doğrudan okunur (`allApps`, `processNames`, `domainSuffixes`,
`pathRegexes`; regex'ler düz yol öneki olarak kullanılır).

### Çıkışlar (outbound)

Kapsam içi trafik varsayılan olarak modun çıkışından (`warp` veya `dpi`) gider. Bir profil bu
bacak için başka bir çıkış adlandırabilir — yakalama tarafı, TCP sonlandırıcı ve kapsam kuralları
değişmez:

| URI | Ne yapar |
|---|---|
| `direct://` | fiziksel NIC, tünel yok |
| `dpi://` | süreç içi TLS parçalayıcı |
| `warp://` | Cloudflare WARP'a WireGuard |
| `socks5://kullanıcı:şifre@host:1080` | SOCKS5; alan adı hedefini proxy çözer |
| `http://kullanıcı:şifre@host:8080` | HTTP CONNECT, isteğe bağlı Basic kimlik |
| `vless://uuid@host:443?security=tls&sni=example.com&insecure=1` | VLESS/TCP, isteğe bağlı TLS |

```bat
cable.exe --run --outbound "vless://...@sunucu:443?security=tls&sni=sunucu" --scope Discord.exe
cable.exe --egress-test "socks5://127.0.0.1:1080" --target 127.0.0.1:9001
```

`--egress-test` tek bir çıkışı TUN, rota ve yönetici hakkı olmadan uçtan uca kanıtlar; CI matrisi
SOCKS5 (adres, alan adı, kimlik), HTTP CONNECT (düz, kimlikli) ve VLESS (TCP, TLS) ile birlikte
başarısız olması gereken iki durumu çalıştırır. Şifreler ve UUID'ler loglara ve duruma yazılmaz.
REALITY ve WebSocket sessizce yorumlanmaz, açıkça reddedilir: yarım uygulama şifreli görünür ve
şifreli olmaz.

Birden çok çıkış bir yedekleme zinciri oluşturur: sırayla denenir, ilk başarılı olan kazanır.

```bat
cable.exe --outbound "socks5://127.0.0.1:1080" --outbound "vless://uuid@yedek:443?security=tls"
cable.exe --outbound-file outbounds.txt
```

Dosya satır başına bir URI alır; isteğe bağlı `ad | uri` ve `#` yorumu desteklenir. Dosyanın
tamamı base64 ise (abonelik bağlantısının döndürdüğü biçim) önce çözülür.

## 5. Derleme

.NET Framework 4.x ile gelen C# derleyicisi yeterlidir:

```bat
build.ps1                 :: dist\cable.exe
build.ps1 -Selftest       :: derle + 51 vektör testi
```

## 6. Çalıştırma

```bat
cable.exe --host --port 9098 --adapter NestOfNET --scope-file scope.json
cable.exe --run --mode dpi --scope curl.exe
cable.exe --probe [--json] [--ports 2408,500]
cable.exe --udp-test stun.l.google.com 19302
cable.exe --dns-test discord.com
cable.exe --wgtest <host:port> <peerKeyBase64> [--echo]
cable.exe --tun-test          :: adaptör + adres + rota + yakalama kanıtı
cable.exe --dpi-test --full   :: sabitlenmiş hedefle veri düzlemi testi
```

### sing-box uyumlulugu

`cable.exe run -c config.json` bir sing-box config'inden tuneli acar — WarpCord ve NetCord'un
urettigi alt kume (TUN inbound, WireGuard endpoint, DoH DNS, alan adi/surec/yol kurallari,
`final`). `cable.exe check -c config.json` dogrular, `cable.exe version` surumu soyler. Eski
uygulamalarin yalnizca `bin\sing-box.exe` dosyasini bu ikiliyle degistirmesi bu yuzden yetti:
config ureticileri, gorevleri, durum betikleri ve GUI aynen calisiyor.

### Kontrol API'si

`127.0.0.1:<port>`, isteğe bağlı `X-Cable-Token` başlığı.

| | |
|---|---|
| `GET /v1/status` | mod, adaptör, TUN, bağlantılar, paketler, baytlar, hızlar, 60 noktalık geçmiş, gecikme örnekleri, uygulama bazlı trafik, olaylar |
| `GET /v1/events` | son 50 günlük satırı |
| `POST /v1/command` | `{"action":"connect\|disconnect\|set-mode\|set-scope\|shutdown","mode":"auto\|warp\|dpi"}` |

## 7. Doğrulama

Aşağıdakilerin tamamı Windows 11 25H2, x64 ve bir Türk ISP hattında ölçüldü.

| Kontrol | Sonuç |
|---|---|
| `--selftest` | **51/51** — RFC 7693/8439/7748 vektörleri, Noise loopback, TLS bölme şekli, DNS tel formatı, 12 TCP durum makinesi senaryosu |
| WireGuard eşleşmesi | initiation bağımsız bir Python uygulamasıyla **bayt bayt aynı**; el sıkışma, keepalive ve veri yankısı bağımsız Python eşine karşı geçti |
| Kabul matrisi (`test/acceptance.ps1`) | **10/10** — Discord API 200 (120–190 ms), kapsam dışı uygulama gerçek IP'de, DNS zehirleme atlatıldı, UDP/STUN, sağlık, telemetri, RAM 45 MB, boşta CPU %0, temiz kapanış |
| Gerçek Discord istemcisi | tünelden `[GatewaySocket] [READY]` |
| Uzun soak | 8 dakikada 117/117 HTTP 200, ort. 95 ms, 134 akış |
| Eşzamanlılık | 50 paralel ile 200 istek: 200/200, 2.3 s, RAM 55 MB |
| Açılış | `--connect`'ten canlı tünele **420 ms** |
| Çökme toparlama | `kill -9` sonrası yeniden bağlanma: bayat rotalar otomatik temizlenir |
| AEAD hızı | ~124 MB/s |

## 8. Sınırlar ve yol haritası

- **IPv6** yakalanır ve ya reddedilir (`--ipv6 block`, güvenli varsayılan duruş) ya da
  tünellenir (`--ipv6 tunnel`, doğrudan/parçalayıcı çıkışta TCP ve UDP). İki boşluk kaldı:
  **WARP modunda iç v6 yok** (akış reddedilir, sızdırılmaz) ve çıkış yolu bu hatta IPv6
  olmadığı için loopback/sentetik paketlerle kanıtlandı.
- **WARP modu geliştirme hattında canlı doğrulanamadı**: 12 uç/port (2408/500/1701/4500)
  kombinasyonunun tamamı sıfır paket döndürdü. WireGuard çekirdeği bağımsız bir eşle doğrulandı;
  WARP yolu Cloudflare'ın yanıt verdiği bir hat gerektiriyor.
- Tek eş, gelen bağlantı yok, siteler arası roaming yok.
- Windows'a özgü: wintun + `IP_UNICAST_IF` tasarımın parçası.
- Motor, `wintun.dll`'i (imzalı, wintun.net tarafından izin verici lisansla dağıtılan) kendi
  yanına yerleştirir.

## 9. Lisans

MIT. WireGuard (Jason A. Donenfeld'in tescilli markası), Cloudflare veya Discord ile bağlantılı
değildir. Bulunduğun ülkenin yasalarına uygun kullan.


