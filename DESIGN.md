# Cable Engine — tasarım sözleşmesi

**Amaç:** WarpCord / NetCord / NestOfNET'in bugün sing-box'tan aldığı veri düzlemini
kendi C# kodumuzla sağlamak. Dış ikili yok, indirme yok, GPL yok, tek süreç.

- Ürün: **Cable Engine** · sürüm 0.1.0 (v1.0 = NestOfNET paritesi)
- Lisans: MIT · dil: C# 5 (in-box `csc.exe`, .NET Framework 4.8) · platform: Windows 10 1809+/11 x64 + ARM64
- Kod: `cable-engine/src/*.cs` → `CableEngine.dll` (yönetilen kütüphane) + `cable.exe` (geliştirici CLI)
- Bağımlılık: yalnız `wintun.dll` (imzalı, izin verici lisans) + Windows CNG/kendi kriptomuz

## 1. Neden bu mimari

sing-box'ın yaptığı iş iki parçaya ayrılır:

1. **Yerel bacak** — uygulamanın TCP/UDP paketleri TUN'dan gelir; bağlantı burada biter.
   Yerel bağlantıdır: RTT ~0, kayıp ~0. Basit bir TCP sonlandırıcı yeterlidir.
2. **İnternet bacağı** — gerçek WARP hattı: 80–300 ms, kayıp var, congestion control gerekir.
   Bu bacakta **Windows'un TCP yığını** kullanılır; biz yalnız paket taşırız.

Bunu mümkün kılan kilit fikir: TUN adaptörüne **iki adres** verilir.

```
172.19.0.1/30   yakalama  (uygulamaların kaynak adresi)
172.200.x.y/32  çıkış     (WARP'ın bize verdiği adres; bizim soketlerimizin kaynağı)
varsayılan rota → TUN
```

- Uygulama paketi `src=172.19.0.1` → TUN'dan bize gelir → sonlandırılır.
- Bizim çıkış soketimiz `bind(WARP/32)` → `src=WARP` → yine TUN'a düşer → tanınır, WG'ye sarılır.
- WG'den dönen paket `dst=WARP/32` → TUN'a enjekte edilir → **çekirdek** doğru sokete teslim eder.

Sonuç: NAT yok, port eşlemesi yok, congestion control yazılmaz, retransmit/RTO/SACK Windows'ta.

## 2. Katmanlar

```
CableEngine
 ├─ TunDevice      wintun oturumu, MTU 1280, adresler, rotalar, adaptör yaşam döngüsü
 ├─ PacketPump     ring → IPv4 ayrıştır → TCP / UDP / ICMP dağıtımı
 ├─ TcpStack       uygulama karşısında "sunucu" rolü; her bağlantı bir Stream
 ├─ Relay          Stream ↔ çıkış soketi kopyalama, kural kararı, sayaç
 ├─ UdpNat         uygulama UDP → WG paketi (port eşleme tablosu, soket yok)
 ├─ DnsRelay       UDP/TCP :53, isim→IP etiketi, önbellek, tünel içi çözümleme
 ├─ Router         kapsam kuralları: alan adı (DNS etiketi/SNI), süreç (PID), allApps, final
 ├─ Dialers        WarpDialer (WG), DirectDialer (fiziksel NIC), FragDialer (127.0.0.1:1081)
 ├─ WgTunnel       Noise IK + transport + reserved + keepalive/rekey + uç failover
 └─ Telemetry      akış tablosu, süreç/alan adı bazlı sayaçlar, olaylar, RTT
```

## 3. Kablo Protokolü (WireGuard)

- Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s; PSK yok (32 sıfır bayt).
- Kripto: BLAKE2s (RFC 7693, kendi), HMAC-BLAKE2s, HKDF (wireguard `kdf`), ChaCha20-Poly1305
  (RFC 8439, kendi; CNG varsa hızlandırma), X25519 (mevcut `Crypto.cs` portu).
- Cloudflare `reserved` baytları initiation başlığına yazılır (WARP yönlendirmesi).
- Keepalive 25 s, rekey 120 s, reject 180 s, 64 paketlik replay penceresi.
- Zaman damgası TAI64N; monotonluk korunur.
- MAC1 = BLAKE2s-128(anahtar = BLAKE2s("mac1----" || peer_public), mesaj).

## 4. TCP sonlandırıcı (yerel bacak)

- Yalnız aktif açılışın karşı tarafı: SYN → SYN-ACK; listen/accept yok.
- MSS 1240, pencere ölçekleme 7 (8 MB ilan), SACK ilan edilmez, timestamp ilan edilmez.
- Giden veri: segmentasyon, sıralı ACK, 3 dup-ACK hızlı yeniden gönderim, RTO (200 ms–2 s, geri çekilme).
- Gelen veri: sıra dışı tampon (64 KB), tekrar → dup-ACK; pencere 4 MB; relay yavaşsa pencere daralır (backpressure).
- Kapanış: FIN/FIN-ACK, TIME_WAIT 30 s, RST, yarım kapanış; hata → uygulamaya RST.
- Her oturum için iki yönlü tek sayaç çifti; baytlar tekrar sayılmaz.

## 5. Kapsam ve kural motoru

`scope.json` doğrudan motor nesnesi olarak gelir (JSON ara ürünü yok). Sıra:

1. `allApps` → özel adresler direct, kalanı tünel.
2. Alan adı eşleşmesi (DNS etiketi veya SNI) → tünel.
3. Süreç imzası / yol öneki (PID → tam yol) → tünel.
4. `final` → direct (veya allApps'te tünel).

Her akış için "hangi kural, hangi süreç, hangi alan adı" kaydı tutulur (GUI kural önizlemesi).

## 6. Telemetri

Akış: süreç yolu, alan adı, up/down bayt, tünel/direct, kural, kurulum RTT'si, süre.
Toplam: rx/tx, 60 saniyelik geçmiş, süreç bazlı ilk 5, olay akışı. Clash API yok.

## 7. Genel API

```csharp
CableEngine.Start(CableProfile)
CableEngine.Stop()
CableSnapshot CableEngine.Snapshot()
CableProbeResult CableEngine.Probe(account, endpoints)   // süreç doğurmadan uç ölçümü
```

`CableProfile`: mode (warp|dpi|auto), scope, account, endpoints, tunAddress, warpAddress,
mtu, fragPort, log/event sink. Başlatma hedefi < 400 ms, durdurma < 300 ms.

## 8. Kabul kapıları (v1.0)

1. Discord API tünelden 200 · 2. Discord ses UDP · 3. Tarayıcı HTTPS+QUIC · 4. Kapsam dışı gerçek IP
5. Süreç kuralı · 6. Alan adı kuralı · 7. DNS zehirleme atlatma · 8. auto→DPI ≤5 s
9. 24 s rekey/keepalive · 10. ağ değişimi · 11. 500 bağlantı + çökme toparlama
12. throughput ≥ sing-box baseline · 13. boşta CPU <%2, RAM <80 MB
14. çevrimdışı, tek exe, sıfır indirme, sıfır GPL · 15. `--selftest` vektörleri

## 9. Test katmanları

- **Vektörler**: BLAKE2s (RFC 7693), ChaCha20-Poly1305 (RFC 8439 §2.8.2), X25519 (RFC 7748), HKDF.
- **El sıkışma**: iki yerel WG örneği (initiator + responder) loopback UDP üzerinde; ayrıca canlı WARP.
- **TCP**: sentetik paket senaryoları (el sıkışma, sıra dışı, dup-ACK, RTO, zero-window, FIN/RST) +
  bellek içi bağlantı koşumu ile gerçek loopback relay üzerinde throughput.
- **Canlı**: NestOfNET kabul matrisinin tamamı; Superonline hattında DPI.

## 10. Yapılmayanlar (v1.0 dışı)

IPv6 tünelleme (v0.2), çoklu eş (tek WARP eşi), gelen bağlantılar, siteler arası roaming,
UDP üzerinden gelen ICMP hata raporlarının tam eşlemesi.

