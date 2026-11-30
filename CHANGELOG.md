# Değişiklik günlüğü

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

