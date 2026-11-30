# Cable Engine — ilerleme günlüğü

Bu dosya v1.0'a kadar her turda güncellenir: ne bitti, neyle kanıtlandı, sırada ne var.

## Durum: v1.0 adayı — kabul matrisi 10/10 (DPI), selftest 51/51, soak 117/117

```
Kabul matrisi (test\acceptance.ps1)          Sonuç
T1  auto mod seçimi                          dpi
T2  Discord API tünelden                     200 · 120-190 ms
T3  kapsam dışı gerçek IP                    78.186.244.156
T4  DNS zehirleme atlatma                    162.159.137.232
T5  UDP (ses yolu, STUN)                     OK 32 bayt · 46 ms
T6  tünel sağlığı                            healthy · 16-17 ms
T7  telemetri                                rx/tx + 60 nokta geçmiş
T8  RAM                                      45.6 MB
T9  boşta CPU                                0 %
T10 temiz kesme                              0 artık rota
```

Açılış süresi: **420 ms** (PowerShell yolundan 3.5 s → 1.3 s → netsh/indeks ile 420 ms).

Ek sağlamlık testleri:

| Test | Sonuç |
|---|---|
| 40 eşzamanlı istek (curl --parallel 20) | **40/40 HTTP 200**, 0.6 s, RAM 45.2 MB |
| Host `kill -9` → yeniden başlat → bağlan | bayat rotalar temizlendi, **200** |
| Canlı kapsam değişimi (`set-scope`) | kapsamda 200 · kapsam dışı 000 · geri 200 |
| WARP tüm uç/portlar (2408/500/1701/4500) | bu hat **hiç yanıt vermiyor** (0 ham paket) |
| **8 dakikalık uzun soak** | **117/117 HTTP 200**, ort. 95 ms, RAM 52.9 MB, 134 TCP akış, 18.848/20.111 paket, temiz kapanış |
| **200 istek / 50 paralel** | **200/200 HTTP 200**, 2.3 s, 122 eşzamanlı akış, RAM 55.2 MB |

## Veri düzlemi — Discord kendi motorumuzdan 200 alıyor

```
Cable Engine --run --mode dpi --hold 15 --scope curl.exe
  tünel başladı · dpi · 172.20.0.1 · Wi-Fi #20 192.168.1.143
  split 458B at 16xx (sni@...)            <- kendi TLS parçalayıcımız
  curl https://discord.com/api/v9/gateway -> HTTP 200 · conn 74 ms · tls 104 ms
  curl https://1.1.1.1/                   -> HTTP 301 · 81 ms
  nslookup discord.com 1.1.1.1            -> 162.159.136.232, ... (zehirleme atlatıldı)
```

Bu, uygulamanın SYN'inin TUN'dan alınıp **kendi TCP yığınımızla** sonlandırıldığı, süreç
kapsamına göre kendi TLS parçalayıcımızla bağlandığı ve yanıtın yeniden uygulamaya yazıldığı
tam yoldur. sing-box, config.json, Clash API, harici parçalayıcı süreci ve 82 MB'lık ikili yok.

### Bitenler

| Parça | Dosya | Kanıt |
|---|---|---|
| BLAKE2s, HMAC, HKDF | `src/Wg/Blake2s.cs`, `src/Wg/Noise.cs` | RFC 7693 + Python çapraz kontrolü |
| ChaCha20-Poly1305 | `src/Wg/Aead.cs` | RFC 8439 §2.8.2 bayt bayt |
| X25519 | `src/Wg/Curve25519.cs` | RFC 7748 vektörleri |
| Noise_IKpsk2 (iki rol) | `src/Wg/Noise.cs` | loopback anahtar eşitliği; WARP initiation'ı bağımsız Python referansıyla **bayt bayt aynı** |
| WireGuard taşıma | `src/Wg/WireGuard.cs` | bağımsız Python responder ile el sıkışma + veri + yankı |
| wintun TUN, adres, MTU, rota | `src/Tun/*`, `src/Net/NetworkConfig.cs` | canlı yakalama; DAD kapatma; adres bind ile doğrulanıyor |
| IPv4/UDP/TCP kurgu-ayrıştırma | `src/Net/Ip.cs`, `src/Tcp/TcpWire.cs` | canlı trafik |
| Süreç sahipliği (PID→yol) | `src/Net/ProcessLookup.cs` | owner logları |
| TCP sonlandırıcı | `src/Tcp/TcpConnection.cs`, `src/Tcp/TcpStack.cs` | HTTPS 200, 126 ms; 496 paketlik testte kararlı |
| Relay + dialer'lar | `src/Net/Egress.cs`, `src/Net/Dialers.cs` | direct ve frag yolları ayrı ayrı 200 |
| **Kendi TLS parçalayıcı** | `src/Net/TlsFrag.cs`, `src/Net/SplittingEgress.cs` | SNI ortasından iki kayıt + 3 ms aralık; Discord 200 |
| **DNS kaçırma (DoH)** | `src/Dns/*`, `src/Net/UdpRelay.cs` | `nslookup discord.com 1.1.1.1` gerçek IP |
| **UDP NAT** | `src/Net/UdpRelay.cs` | STUN tünelden 32 bayt / 52 ms (ses yoluyla aynı) |
| Motor (profil, rota, kapsam, durum) | `src/Engine/*` | `--run` ile uçtan uca |
| Kripto/Taşıma/TLS/DNS selftest | `--selftest` | **51/51**, AEAD ~124 MB/s |
| TCP durum makinesi testleri | `src/Tcp/TcpSelfTest.cs` | sentetik SYN/ACK/veri/sıra dışı/FIN/RST senaryoları |
| Telemetri | `src/Engine/CableEngine.cs` | saniyelik rx/tx, 60 nokta geçmiş, 15 s gecikme ölçümü |

### Yol boyunca çözülen gerçek sorunlar (kayda değer)

- TUN'a yazılan paketin yönü: kaynak **uzak**, hedef yerel adres olmalı (ilk denemede ters).
- TUN'dan okunan paketler **giden** paketlerdir: kaynak bizim adaptör adresimiz.
- wintun adaptöründe adres **Tentative** kalıyor (ARP yok) → DAD kapatıldı, sonra adres
  `bind()` ile doğrulanıyor; "netsh başarı döndü" yeterli değil.
- netsh yeni adaptörde bayat arayüz nesnesine çözülebiliyor → yapılandırma PowerShell
  NetTCPIP cmdlet'lerine taşındı.
- `IP_UNICAST_IF` tek başına yetmiyor: fiziksel arayüz için **gölge /1 rotaları** (metric 9000)
  gerekiyor, yoksa bağlı soket tünelin rotasına düşüyor.
- Yerel ağdaki parçalayıcı, ClientHello'yu tek okumada bekliyor; uygulama iki parça yazınca
  kayıt bölme bozuluyor → **parçalayıcı motorun içine alındı** (`TlsFrag` + `SplittingEgress`).
- İlk split denemesi Discord'da RST yedi: kesim ClientHello'nun 1/3'ündeydi, SNI tek kayıtta
  kalıyordu. Kesim **SNI ortasına** taşındı ve kayıtlar **3 ms aralıkla** gönderildi → 200.
- DNS yanıtı TUN okuyucu iş parçacığında çözülmeye çalışılınca kilitleniyordu (DoH isteği de
  aynı yığından geçiyor) → çözümleme `ThreadPool`'a alındı.
- RST, `SYN_SENT` durumundaki uygulamaya ACK'siz gönderilince yok sayılıyordu → ACK'li RST.

### Host (kontrol API'si) — entegrasyona hazır

```
cable.exe --host --port 9107 --scope curl.exe
GET  /v1/status            -> JSON (running, mode, tun, connections, packets, bytes, events)
GET  /v1/events
POST /v1/command           -> {"action":"connect|disconnect|set-mode|shutdown","mode":"auto|warp|dpi"}
```

Canlı doğrulama (host üzerinden):

```
POST connect (dpi)         -> {"ok":true,"mode":"dpi"}
curl discord.com/api/v9/gateway -> 200 · conn 151 ms · tls 188 ms
curl 1.1.1.1                    -> 301 · 114 ms
GET status                      -> 5 akış · 87 paket · mod dpi
shutdown                        -> 0 artık rota kaldı
```

Açılış süresi tek PowerShell çağrısıyla **3.5 s → 1.3 s** indi; iphlpapi ile <500 ms hedefi duruyor.

Soak (host üzerinden, 70 s): **30/30 HTTP 200**, gecikme 16 ms, 420/446 paket, durdurma sonrası
**0 artık rota**. `nslookup`/`curl` ile aynı anda DNS + TCP + UDP (STUN) çalıştı.

### Sırada

1. **Açılış süresi**: 1.3 s → <500 ms (PowerShell yerine iphlpapi).
2. **WARP modu canlı doğrulama**: bu hat WARP'ı engelliyor; uygun hatta `--host` + `connect` (mod warp).
3. NestOfNET entegrasyonu (`engine: cable`), GUI alanları, Clash/config kaldırma, v1.0 kabul matrisi.
4. 24 saat soak + kabul matrisinin tamamı.

### Test ortamı notu

Testler sırasında WarpCord/NestOfNET görevleri **durduruldu ve devre dışı bırakıldı**
(`test/takeover.ps1 -Stop`), böylece rota tablosu Cable Engine'e ait oldu. Geri açmak için:

```powershell
test\takeover.ps1 -Restore
```

Parçalayıcı test için ayrıca elle başlatıldı: `NestOfNET.Engine.exe --frag --port 1081`.

### Komutlar

```bat
build.ps1 -Selftest                 :: derle + 30 vektör testi
dist\cable.exe --selftest                        :: kripto/el sıkışma vektörleri
dist\cable.exe --wgtest <host:port> <peerKey> --echo
dist\cable.exe --probe [--ports 2408,500] [--json]
dist\cable.exe --tun-test                        :: adaptör + adres + rota + yakalama
dist\cable.exe --dpi-test --frag 1081 --full [--direct] [--plain]
dist\cable.exe --run --mode dpi --frag 1081 --host discord.com --ip 162.159.128.233 --path /api/v9/gateway
dist\cable.exe --tls-test one.one.one.one 1.1.1.1
python test\wg_responder.py --port 51821
```










