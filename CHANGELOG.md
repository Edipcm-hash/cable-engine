# Değişiklik günlüğü

## 2.0.0 — kendi sunucun

### Çıkış zinciri ve profil dosyası

- Birden çok `--outbound` ve/veya `--outbound-file <dosya>`: sırayla denenir, ilk başarılı
  olan kazanır. Bir uç engellendiğinde sonraki onu kapatır.
- Dosya biçimi: satır başına bir URI, isteğe bağlı `ad | uri`, `#` yorum. Dosyanın tamamı
  base64 ise (abonelik bağlantısının döndürdüğü biçim) önce çözülür.
- `/v1/status` `outbound` alanı zinciri `a > b` olarak gösterir.
- **Kanıt:** `test\egress.ps1` **12/12** — ölü ilk uç + çalışan yedek, hepsi ölü (ret),
  dosyadan zincir dahil.

### WARP içinde IPv6

- Hesap dosyasındaki `addressV6` artık kullanılıyor: TUN adaptörüne yakalama adresinin yanına
  WARP v6 adresi eklenir, dialer v6 hedefler için bu adrese bağlanır, relay v6 akışını bu adrese
  yazar ve yanıtı port eşlemesiyle uygulamaya döndürür; bu adresten gelen paketler uygulama
  trafiği sanılmadan WireGuard'a verilir.
- Hesapta v6 adresi yoksa akış reddedilir, sızdırılmaz.
- WARP bu hatta erişilemediği için kanıt sentetik: `--selftest` içinde 7 "warp6" kontrolü
  (kaynak yeniden yazımı, port eşlemesi, yük, iki yön checksum) → **76/76**. Kabul matrisi
  10/10 ve sızıntı matrisi 10/10 değişmedi.

### IPv6 tünel modu (TCP + UDP)

- `--ipv6 tunnel`: v6 TCP sonlandırıcıya, v6 UDP relay'e gider; blok modunda reddedilir.
- WARP içinde v6 yok: o modda v6 akışı sessizce sızmaz, açık hata döner.
- **Kanıt:** `--selftest` 69/69 (v6 TCP el sıkışma/checksum/MSS, v6 UDP loopback yankısı),
  `test\ipv6.ps1` 7/7 canlı.

### Fail-closed kill switch

- `--fail-closed`: kapsam içi programlar fiziksel arayüzde bloklanır, TUN tek yol kalır;
  motor ikilisi muaf. `kill -9` sonrası kurallar kalır (fail-closed), temiz kapanış kaldırır.
- **Kanıt:** `test\killswitch.ps1` 7/7.

### Egress çeşitliliği

- `--outbound`: `direct`, `dpi`, `warp`, `socks5` (RFC 1928/1929), `http` (CONNECT + Basic),
  `vless` (TCP + TLS). Şifreler/UUID loglara yazılmaz; REALITY ve WebSocket açıkça reddedilir.
- `--egress-test`: TUN, rota ve yönetici hakkı olmadan tek çıkışı uçtan uca doğrular.

### Altyapı

- Kaynak/ürün kayması kapatıldı: yayımlanan kaynak gönderilen ikiliyle aynı.
- CI: derleme + `--selftest` + AEAD tabanı + egress matrisi.
- Sürüm tek kaynağı (`VERSION` + git sha), `--version` ve `/v1/status` `build` alanı.

## 2.0.0-dev — kendi sunucun (devam ediyor)

''### Fail-closed kill switch

- `--fail-closed`: kapsam içi her program için **fiziksel arayüzde** çıkış blok kuralı
  (`Cable-Block-*`) kurulur; TUN yolu açık kalır. Motorun kendi ikilisi kuraldan muaftır —
  yoksa dialer'ın kendi soketleri de bloklanır ve tünel kendini kilitler (bu, ilk denemede
  yakalandı: `cable.exe` kapsamdaydı).
- Çökme senaryosunda rotalar gider, kurallar kalır: kapsam içi uygulama gerçek hatta dönemez.
  Sonraki açılış önce eski `Cable-Block-*` kurallarını siler, sonra yenilerini kurar.
- Kapsam içi yeni bir uygulama görüldüğünde kural akış yolunda değil, iş parçacığı havuzunda
  eklenir; paket işleme beklemez.
- `/v1/status`: `failClosed`, `blockedPrograms`.
- **Canlı kanıt** (`test\killswitch.ps1`): kural kuruldu, kapsam içi curl tünelden 200 aldı,
  süreç `kill -9` ile öldürüldükten sonra kural durdu ve curl gerçek hatta çıkamadı (000),
  temizlikten sonra internet geri geldi — **7/7**.

### IPv6 tünel modu (TCP)

- `--ipv6 tunnel`: yakalanan v6 paketleri reddedilmek yerine TCP sonlandırıcıya verilir.
  TcpWire artık iki aileyi de kurar/ayrıştırır: 40 baytlık başlık, v6 sözde başlığı üzerinden
  checksum, MSS 1220. `TcpStack` yerel v6 yakalama adresini de tanır.
- Dialer'lar adres ailesine göre soket kurar; fiziksel arayüze `IPV6_UNICAST_IF` ile sabitlenir.
  WARP modunda v6 henüz yok ve bunu sessizce sızdırmak yerine açık hata döndürür.
- v6 UDP bu sürümde **düşürülür** (sızdırılmaz); QUIC/v6 ses yolu bir sonraki adım.
- `/v1/status`: `v6Tunneled` sayacı; blok modunda `v6Rejected` artmaya devam eder.
- **Kanıt:** `--selftest` 64/64 (5 yeni v6 TCP vektörü: SYN→SYN-ACK, yön, checksum, MSS 1220,
  uygulama verisinin egress'e gitmesi) ve `test\ipv6.ps1` **7/7** (rotalar, 88 v6 paketi yığına
  geldi, 0 red, uygulama 2 sn'de düştü, v4 tüneli bozulmadı, kapanışta 0 rota).

### IPv6: yakala ve reddet'

- `--ipv6 block`: TUN adaptörüne `fd00:cab1:e::1/126` yakalama adresi ile `::/1` ve `8000::/1`
  rotaları kurulur; gelen her v6 paketi TCP RST (SYN'e RST|ACK) veya ICMPv6 port unreachable
  ile yanıtlanır. Uzantı başlıklı paketler sınıflandırılamadığı için düşürülür — düşen paket
  sızıntı değildir.
- Rotaların gerçekten tabloda olduğu ve adresin `bind()` ile bağlanabildiği doğrulanır; kurulum
  başarısızsa uyarı loglanır ve mod etkin sayılmaz.
- `--run`/`--host` üzerinde `--ipv6 block`; `/v1/status` içinde `v6Rejected` sayacı.
- **Canlı kanıt** (`test\leaks.ps1`, bu makinede): yakalama adresi ve iki rota kuruldu, literal
  bir v6 hedefe bağlantı 2 sn'de reddedildi, 71 v6 paketi sayıldı, Discord v4 tünelinden 200,
  kapsam dışı gerçek IP korundu, kapanışta 0 artık rota — **10/10**.

### Egress çeşitliliği'

- **`OutboundSpec` + `--outbound <uri>`**: kapsam içi trafiğin internet bacağı artık modun
  varsayılanı yerine adlandırılmış bir çıkışa gider. `direct://`, `dpi://`, `warp://`,
  `socks5://[user:pass@]host:port`, `http://[user:pass@]host:port`,
  `vless://uuid@host:port?security=tls&sni=...&insecure=1`.
- **SOCKS5** (RFC 1928) + kullanıcı/şifre (RFC 1929); alan adı hedefi ATYP 3 ile taşınır,
  DNS çözümü sunucuda kalır.
- **HTTP CONNECT** + Basic proxy kimlik doğrulaması.
- **VLESS/TCP**, isteğe bağlı TLS (SslStream) ile; UUID ve şifre loglara yazılmaz. REALITY ve
  WebSocket bilerek reddedilir: yarım destek, şifreli görünen açık bağlantıdan kötüdür.
- Motor, çıkışı `/v1/status` içinde `outbound` alanıyla bildirir; gecikme ölçümü artık gerçek
  çıkışı sınar.
- **`--egress-test <uri> --target host:port`**: TUN, rota ve yönetici hakkı olmadan tek bir
  çıkışı uçtan uca doğrular (yankı sunucusuna yaz, aynısını geri al).

### Test ve altyapı

- `test/egress_servers.py`: loopback üzerinde echo, SOCKS5 (auth'lu/auth'suz), HTTP CONNECT ve
  VLESS (düz + TLS) sunucuları; `test/make-cert.ps1` dış araç olmadan PEM sertifika üretir.
- `test/egress.ps1`: 9 senaryo — SOCKS5 IP/alan adı/kimlik, HTTP düz/kimlik, VLESS TCP/TLS ve
  iki negatif durum (yanlış UUID, yanlış proxy şifresi) **9/9**.
- **CI** (`.github/workflows/ci.yml`): derleme + `--selftest` (51/51) + AEAD tabanı + egress
  matrisi, her push ve PR'da.
- **Sürüm tek kaynağı**: `VERSION` + derleme sırasında üretilen `BuildInfo.g.cs` (git sha,
  derleme zamanı). `--version` artık `2.0.0-dev (sha)` yazar; `/v1/status` `build` alanı taşır.

### Kaynak eşitleme

- Ürün ağacında kalan altı sıcak yol dosyası (owner tablosu 4-tuple + 250 ms TTL, DNS
  single-flight, bağlantı başına adres baytları, paylaşılan CSPRNG, `Ipv4.TryParse` ara dizi
  yok, DNS test bayrakları) yayımlanan depoya geri alındı: yayımlanan kaynak artık gönderilen
  ikiliyle aynı.

## 0.1.0 — v1.0 adayı

İlk sürüm: sing-box'ın yerini alan, sıfırdan yazılmış C# tünel motoru.

### Veri düzlemi

- **WireGuard** (`src/Wg`): Noise_IKpsk2, BLAKE2s, HMAC/HKDF, ChaCha20-Poly1305, X25519,
  Cloudflare `reserved` baytları, keepalive 25 s, rekey 120 s, 64 paketlik replay penceresi.
  Bağımsız Python referansıyla initiation **bayt bayt aynı**; canlı eşleşme testi
  (`test/wg_responder.py`) el sıkışma + veri + yankı ile geçiyor.
- **TUN** (`src/Tun`): wintun P/Invoke, MTU 1280, DAD kapalı, adres `bind()` ile doğrulanıyor.
- **TCP sonlandırıcı** (`src/Tcp`): SYN-ACK, pencere ölçekleme, sıra dışı tampon, RTO/hızlı
  yeniden gönderim, FIN/RST/TIME_WAIT; 12 senaryoluk çevrimdışı test.
- **Kendi TLS parçalayıcısı** (`src/Net/TlsFrag.cs`): ClientHello iki kayda bölünür, kesim
  **SNI'ın ortasında**, kayıtlar 3 ms aralıkla gönderilir.
- **DNS** (`src/Dns`): UDP/53 kaçırılır, DoH ile tünel içinden çözülür, TTL önbelleği ve
  isim→IP etiketi.
- **UDP NAT** (`src/Net/UdpRelay.cs`): WARP'ta paket NAT, DPI'da fiziksel soket; ses/QUIC.
- **Kapsam** (`src/Engine`): süreç adı, yol öneki, alan adı, `allApps`; `scope.json` uyumlu.

### Kontrol düzlemi

- `cable.exe --host`: loopback JSON API (`/v1/status`, `/v1/events`, `/v1/command`).
- Telemetri: saniyelik rx/tx, 60 noktalık geçmiş, 15 saniyede bir gecikme ölçümü.
- Açılış **420 ms**; temiz kapanış (rota/adaptör artığı yok); çökme sonrası toparlama.

### Doğrulama

- `--selftest` **51/51** (RFC 7693/8439/7748 vektörleri, Noise, TLS bölme, DNS, TCP senaryoları).
- Kabul matrisi **10/10** (`test/acceptance.ps1`): Discord 200, gerçek IP kapsam dışında,
  DNS zehirleme atlatma, UDP STUN, sağlık/telemetri, RAM 45 MB, boşta CPU %0, temiz kesme.
- 40 eşzamanlı istek: 40/40; 70 s soak: 30/30.

### Bilinen sınırlar

- IPv6 henüz yok.
- WARP canlı yolu geliştirme hattında doğrulanamadı (hat WARP'ı düşürüyor); çekirdek
  bağımsız eşle doğrulandı.
- Tek eş (WARP), gelen bağlantı yok.
- Windows'a özgü: wintun + `IP_UNICAST_IF`.

