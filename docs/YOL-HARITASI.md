# Cable Engine — Geliştirme Yol Haritası

**Tarih:** 2026-12-11 · **Kapsam:** v1.0-C.E sonrası → 2027 ortası
**Baz alınan kod:** `Edipcm-hash/cable-engine` @ `ffe228f` (30 Kas 2026) · `NestOfNET` @ `f9c76c5` (vendor kopya, 3–4 Ara 2026)
**Yerinde ölçüm (bu belge yazılırken):** `cable.exe --selftest` → **51/51**, AEAD **120.6 MB/s**; `dist\cable.exe` **158.208 B**.

> **Durum — 2026-12-11, v2.0.0 etiketi atıldı.** S0 (tek kaynak + CI + sürüm), F1'in
> fail-closed ve v6-sızıntı kısmı, F4 (outbound soyutlaması, SOCKS5/HTTP/VLESS, zincir,
> dosya/abonelik içe aktarma) bitti. F2 (IPv6) TCP ve UDP tünel moduyla büyük ölçüde bitti;
> **WARP içi v6** ve gerçek v6 hat doğrulaması açık. F3 (WARP canlı kanıtı) hat kısıtı
> yüzünden açık. Kanıt: selftest 69/69, egress 12/12, IPv6 7/7, sızıntı 10/10, kill switch 7/7.

---

## 0. Özet

Motor v1.0-C.E ile "sing-box'ın yerine geçen, indirmesiz, MIT, tek süreç" hedefini tutturdu ve NestOfNET 2.x'e girdi. Bundan sonrası üç eksende ilerlemeli:

1. **Doğruluk ve sızıntısızlık** (P0) — bugün IPv6 tünellenmiyor, motor çökerse kapsam açık kalıyor, WARP yolu canlı doğrulanmadı, CI yok. Bunlar özellik değil, güven açığı.
2. **Egress çeşitliliği** (P1) — WARP bazı hatlarda (kendi ölçümünüz: 12 uç/port, 0 yanıt) tamamen ölü; `dpi` modu IP gizlemiyor. Kullanıcının kendi sunucusunu getirebilmesi (SOCKS5 → VLESS+Reality) ürünün en büyük büyüme kaldıracı.
3. **Ürünleşme** (P2) — imza, kurulum, güncelleme, ARM64, tanı paketi.

En kritik bulgu: **yayımlanan kaynak, gönderilen ikilinin gerisinde.** NestOfNET içindeki kopyada 10 dosya daha yeni (v2.2 performans işi: bağlantı başına adres baytları, paylaşılan CSPRNG, O(1) owner tablosu). Bu, MIT deposunun "gönderilen sürümün kaynağı" olma özelliğini bozuyor — ilk iki günde kapatılmalı.

**İlk 5 iş, bu sırayla:** G1 kaynak kayması → G5 CI → G3 fail-closed → G2 IPv6 (önce blok, sonra tam) → G4 WARP canlı kanıtı.

---

## 1. Bugün nerede

| Yetenek | Durum | Kanıt |
|---|---|---|
| WireGuard (Noise_IKpsk2, BLAKE2s, ChaCha20-Poly1305, X25519) | Var, bağımsız Python eşiyle bayt-eş | `src/Wg/*`, `test/wg_responder.py` |
| TUN (wintun 0.14 API), MTU 1280, rota sahipliği | Var | `src/Tun/*`, `src/Net/NetworkConfig.cs` |
| TCP sonlandırıcı (yerel bacak) | Var; SYN-ACK, pencere, RTO, FIN/RST | `src/Tcp/*`, 12 senaryo |
| TLS parçalayıcı (SNI ortası, 2 kayıt, 3 ms) | Var, canlı Discord 200 | `src/Net/TlsFrag.cs` |
| DNS kaçırma + DoH + TTL önbelleği | Var | `src/Dns/*` |
| UDP NAT / DPI soketi | Var | `src/Net/UdpRelay.cs` |
| Bölünmüş tünel (süreç, yol, alan adı, allApps) | Var | `src/Engine/*` |
| Kontrol API (loopback JSON + jeton) | Var | `src/Host/ControlHost.cs` |
| sing-box uyumluluğu (`run -c`, `check -c`, `version`) | Var, **yalnız TUN inbound + WireGuard endpoint alt kümesi** | `src/Compat/SingBoxCompat.cs` |
| Telemetri (rx/tx, 60 nokta, gecikme, olaylar) | Var | `/v1/status` |
| IPv6 | **Yok** — IPv4 kurgu-ayrıştırma, `0.0.0.0/1` + `128.0.0.0/1` rota | `src/Net/Ip.cs:24`, `NetworkConfig.cs:154` |
| Fail-closed / motor içi kill switch | **Yok** — NestOfNET firewall tarafında, motor çökünce arada açık | `NestOfNET/engine/src/*` |
| Çok uçlu egress / kendi sunucun | **Yok** — tek WARP eşi veya dpi | `src/Net/Dialers.cs` |
| CI | **Yok** (`.github` dizini mevcut değil) | — |
| İmzalı ikili / kurulum / güncelleme | **Yok** (NestOfNET gömüyor) | — |
| Sürüm tek kaynağı | **Yok** — ikili `0.1.0`, README `v1.0-C.E` | `--version` |
| Ölçülen kapılar | Selftest 51/51 (bugün), kabul 10/10, soak 117/117 (30 Kas) | `PROGRESS.md` |

### Belge-kod çelişkileri (düzeltilecek)

| İddia | Gerçek |
|---|---|
| README: "147 KB `cable.exe`" | 158.208 B = **154.5 KB** |
| PROGRESS: "build.ps1 -Selftest :: derle + 30 vektör testi" | **51** vektör |
| DESIGN: "`CableEngine.dll` (yönetilen kütüphane) + `cable.exe`" | Yalnız `cable.exe` üretiliyor |
| DESIGN: platform "x64 + ARM64" | Derleme `anycpu`, `wintun.dll` mimariye bağlı, ARM64 hiç denenmedi |
| PROGRESS: açılış "1.3 s" | CHANGELOG/README: **420 ms** |

---

## 2. Boşluklar (öncelik sırasıyla)

| # | Boşluk | Önem | Neden şimdi | Efor |
|---|---|---|---|---|
| **G1** | Kaynak/ürün kayması: vendor kopyada 10 dosya yeni (`TcpConnection`, `Ip`, `TcpWire`, `ProcessLookup`, `DnsResolver`, `AccountFile`, `SingBoxCompat`, `DpiTestCommand`, `DnsTestCommand`, `TunTestCommand`) | **P0** | Gönderilen ikilinin kaynağı depoda yok; düzeltmeler tek taraflı kayboluyor | 2 g |
| **G2** | IPv6 sızıntısı: v6 trafiği tünellenmiyor, kapsam içi uygulama gerçek v6 ile çıkıyor | **P0** | "Tünellendi" sanılan bağlantı gerçek IP'yi gösteriyor; sessiz güven kaybı | 3 g (blok) / 20 g (tam) |
| **G3** | Fail-closed yok: motor çöker/öldürülürse rotalar silinir, uygulama açık hatta döner | **P0** | `kill -9` senaryosu test edilmiş ama sızıntı penceresi ölçülmemiş | 3 g |
| **G4** | WARP yolu canlı doğrulanamadı (12 uç/port, 0 paket) | **P0** | Ürünün "IP gizleyen" tek modu kanıtsız | 3 g + hat |
| **G5** | CI yok | **P0** | 51/51 yalnız elle; ilk kırılma sahada görülür | 2 g |
| **G6** | Sızıntı/DNS test paketi yok (v6, DoT/DoQ, sabit IP DoH, ICMP) | **P0** | Kabul matrisi 10 testte sızıntı ölçmüyor | 2 g |
| **G7** | Kendi sunucun yok: yalnız WARP + dpi | **P1** | WARP engelli hatlarda ürün "gizleme" vaadini yerine getiremiyor | 30 g |
| **G8** | 1000 akış / bellek tavanı doğrulanmadı (bugün 200 istek/50 paralel) | P1 | Ölçek iddiası test edilmemiş | 5 g |
| **G9** | Kontrol düzlemi sertleştirme: LAN dinleyici, jeton karşılaştırması, HTTP (TLS'siz) | P1 | Telefon uygulaması aynı API'yi kullanıyor | 3 g |
| **G10** | Ağ değişimi / uyku-uyanma / adaptör kaybı otomasyonu | P1 | Sahada en sık şikâyet bu | 3 g |
| **G11** | İmzasız ikili → SmartScreen/AV | P2 | Kurulum sürtünmesi | 3 g |
| **G12** | ARM64 yok | P2 | Yeni Windows cihazların payı artıyor | 3 g |
| **G13** | Güncelleme mekanizması yok | P2 | NestOfNET eliyle taşınıyor | 4 g |
| **G14** | Tanı paketi yok (`--doctor`) | P2 | Destek maliyeti | 2 g |
| **G15** | C# 5 tavanı (in-box `csc.exe`, .NET 4.8) | Karar | `Span`, `ValueTuple`, `async` iyileştirmeleri yok | — |
| **G16** | wintun tek tedarikçi (0.14, 2021'den beri durgun) | Karar | Windows sürüm değişiminde kırılma riski | — |

---

## 3. Karar noktaları

| # | Karar | Seçenekler | Öneri | Gerekçe |
|---|---|---|---|---|
| **D1** | Tek kaynak nerede? | (a) standalone depo ana, NestOfNET alt modül (b) NestOfNET içinde yaşasın | **(a)** | MIT vaadi + bağımsız sürüm + CI; ürün yalnız tüketir |
| **D2** | IPv6 stratejisi | (a) yalnız blok (b) tam tünel | **Önce (a), sonra (b)** | Blok 3 günde sızıntıyı kapatır; tam tünel 20 gün ve NDP/PMTUD bilinmeyeni var |
| **D3** | Protokol genişliği | (a) yalnız WARP+dpi (b) SOCKS5/HTTP (c) VLESS+Reality | **(b) → (c)** | SOCKS5 5 günde herhangi bir Xray/sing-box sunucusuna kapı açar; Reality asıl çözüm |
| **D4** | Dil/runtime | (a) C# 5 + .NET 4.8 (b) Roslyn ile C# 7.3, aynı runtime (c) .NET 8 self-contained | **(b)** | Runtime değişmez, ikili 150 KB kalır; Roslyn yalnız derleme makinesinde |
| **D5** | Kod imzalama | (a) yok (b) Azure Trusted Signing (c) EV sertifika | **(b)** | Aylık düşük maliyet, SmartScreen itibarı zamanla birikir |
| **D6** | LAN API | (a) kalsın (b) kaldır (c) jeton + TLS + arayüz bağlama | **(c)** | Telefon özelliği değerli; ama düz HTTP + LAN riskli |

> D1–D6 karara bağlanmadan S0 fazı kapanmaz; her karar `docs/KARARLAR.md` içine tek paragraf gerekçeyle yazılır.

---

## 4. Fazlar ve takvim

| Faz | Sürüm | Tema | Süre | Tarih |
|---|---|---|---|---|
| S0 | 1.0.1 | Tek kaynak + CI + sürüm disiplini | 2 hafta | 12–25 Ara 2026 |
| F1 | 1.1 | Sızıntısız (v6 blok, fail-closed, DNS) | 3 hafta | 28 Ara – 15 Oca 2027 |
| F2 | 1.2 | IPv6 tam destek | 6 hafta | 18 Oca – 26 Şub 2027 |
| F3 | 1.3 | WARP kanıtı + çok uç + obfuscation | 3 hafta | 1–19 Mar 2027 |
| F4 | 2.0 | Kendi sunucun (SOCKS5 → VLESS+Reality) | 9 hafta | 22 Mar – 21 May 2027 |
| F5 | 2.1 | Ürünleşme (imza, kurulum, ARM64, tanı) | 6 hafta | 24 May – 2 Tem 2027 |

```mermaid
gantt
    dateFormat YYYY-MM-DD
    axisFormat %d %b
    section Temel
    S0 Tek kaynak + CI           :s0, 2026-12-12, 14d
    section Güvenilirlik
    F1 Sızıntısız (1.1)          :f1, 2026-12-28, 21d
    F2 IPv6 tam (1.2)            :f2, 2027-01-18, 42d
    F3 WARP + çok uç (1.3)       :f3, 2027-03-01, 21d
    section Büyüme
    F4 Kendi sunucun (2.0)       :f4, 2027-03-22, 63d
    section Ürün
    F5 Ürünleşme (2.1)           :f5, 2027-05-24, 42d
    section Sürekli
    CI + nightly soak            :crit, 2026-12-19, 200d
```

Toplam ≈ **107 iş günü** + %25 tampon ≈ 27–28 hafta (tam zamanlı). Yarı zamanlı (≈20 s/hafta) 11–13 ay.

---

## 5. Faz detayları

### S0 — Tek kaynak, CI, sürüm disiplini (8 iş günü)

| ID | İş | Çıktı | Efor |
|---|---|---|---|
| S0.1 | Vendor kopyadaki 10 dosyayı standalone'a taşı; farkı satır satır gözden geçir | Tek kaynak, `git diff` temiz | 2 g |
| S0.2 | NestOfNET tarafını alt modül/derleme çıktısına çevir; `cable.exe` SHA-256'sını NestOfNET sürümüne yaz | Provenance | 1 g |
| S0.3 | `.github/workflows/ci.yml`: windows-latest → derle + `--selftest` + `--bench` eşiği (AEAD ≥ 100 MB/s) | Yeşil CI | 2 g |
| S0.4 | `tools/check_docs.ps1`: README/PROGRESS/CHANGELOG'daki sayıları koddan/ölçümden doğrula (147 KB, 30 vektör, 420 ms vb.) | Doküman-kod tutarlılığı | 1 g |
| S0.5 | Sürüm tek kaynağı: `VERSION`, derleme zamanı git SHA, `/v1/status` içinde `build` alanı | `0.1.0` karmaşası biter | 1 g |
| S0.6 | Release paketi: `cable.exe` + `wintun.dll` + LICENSE + `SHA256SUMS` + sürüm notu | İmzalanabilir artifact | 1 g |

**Çıkış kriteri:** `git log` tek hat; CI yeşil; `dist\cable.exe --selftest` 51/51; README'deki her sayı `check_docs` ile doğrulanıyor; v1.0.1 etiketi ve artifact yayında.

---

### F1 — Sızıntısız (12 iş günü, v1.1)

| ID | İş | Dosya / yaklaşım | Efor |
|---|---|---|---|
| F1.1 | `--ipv6=block` modu: kapsam içi süreçlerin v6 çıkışı WFP/firewall ile bloklanır; `auto` v6 varsa blok, yoksa no-op | `src/Engine/CableProfile.cs`, yeni `src/Net/V6Block.cs` | 3 g |
| F1.2 | DNS sızıntı denetimi: 853 (DoT/DoQ), sabit IP'li DoH, AAAA cevaplarında v6 hedef; politika `block|tunnel` | `src/Dns/*`, `src/Net/UdpRelay.cs` | 3 g |
| F1.3 | Motor içi fail-closed: firewall kuralı motorun sahipliğinde, `kill -9` sonrası kalıcı; `--fail-closed` | `src/Engine/CableEngine.cs`, yeni `src/Net/KillSwitch.cs` | 3 g |
| F1.4 | Toparlanma: adaptör lease dosyası, sahiplik işareti, açılışta artık temizliği, ağ değişiminde yeniden bağlanma | `CableEngine.cs`, `NetworkConfig.cs` | 2 g |
| F1.5 | `test/leaks.ps1`: 12 senaryo (v6 site, v6 DNS, DoT, sabit IP DoH, ICMP, UDP/443, WebRTC, kill -9 sonrası 5 sn) | Yeni test | 1 g |

**Çıkış kriteri:** `leaks.ps1` 12/12; `kill -9` sonrası 0 sızıntı penceresi (ölçülmüş); kabul matrisi 10/10 korunuyor; sızıntı testleri CI'da gecelik.

---

### F2 — IPv6 tam destek (20 iş günü, v1.2)

| ID | İş | Efor |
|---|---|---|
| F2.1 | wintun üzerinde v6 adres + ND/otomatik yapılandırma; iki adres (yakalama/çıkış) | 4 g |
| F2.2 | Rota: `::/1` + `8000::/1`, gölge rotalar, v6 DAD/PMTUD | 2 g |
| F2.3 | `Ip.cs`: v6 kurgu-ayrıştırma, uzantı başlıkları, jumbogram reddi | 3 g |
| F2.4 | TCP sonlandırıcı v6 (pseudo-header checksum), MSS 1220 | 2 g |
| F2.5 | UDP NAT v6 (WARP içi + dpi doğrudan) | 2 g |
| F2.6 | DNS AAAA + v6 hedef etiketleme | 1 g |
| F2.7 | WG içinde v6 (allowed-ips, WARP v6 adresi) | 3 g |
| F2.8 | Kabul: v6-only site, v6 sızıntı testleri, MTU 1280 kara delik yok | 2 g |
| F2.9 | Regresyon matrisi 10 → 18 test (v4+v6 çift hat) | 1 g |

**Çıkış kriteri:** v6-only hedef tünelden yükleniyor; `leaks.ps1` v6 senaryoları 0 sızıntı; v4 kabul matrisi bozulmuyor; 24 s soak v6 açıkken temiz.

**Risk:** Windows TUN'da v6 ND davranışı sürüm sürüm değişiyor — %30 tampon bu fazın içinde.

---

### F3 — WARP kanıtı, çok uç, obfuscation (12 iş günü, v1.3)

| ID | İş | Efor |
|---|---|---|
| F3.1 | Bulut VPS/farklı ISP hattında WARP canlı doğrulama; `--wgtest` otomasyonu + pcap kanıtı | 3 g |
| F3.2 | Uç sağlık skoru (EWMA RTT, başarı oranı, son hata), `endpoints.json`, failover < 1 s | 3 g |
| F3.3 | Handshake telemetrisi (`handshakeMs`, `endpoint`, rekey sayacı) status şemasına | 1 g |
| F3.4 | DPI sertleştirme: kayıt sırası/padding/sahte kayıt varyantları; 3 ISP × 6 hedef matrisi | 3 g |
| F3.5 | 24 s soak + ağ değişimi (Wi-Fi ↔ Ethernet, uyku/uyanma) otomasyonu | 2 g |

**Çıkış kriteri:** Gerçek WARP üzerinden Discord 200 (kanıtlı); 10/10 failover; 24 s soak 0 çökme, 0 artık rota; DPI matrisi ≥ 8/9.

---

### F4 — Kendi sunucun: egress çeşitliliği (35 iş günü, v2.0)

| ID | İş | Efor |
|---|---|---|
| F4.1 | `IOutbound` soyutlaması + kural bazlı yönlendirme (kapsam → outbound etiketi) | 3 g |
| F4.2 | SOCKS5 (UDP associate dahil) ve HTTP CONNECT outbound | 5 g |
| F4.3 | Profil/abonelik içe aktarma (sing-box outbound alt kümesi, base64 abonelik) | 4 g |
| F4.4 | VLESS (TCP/TLS/WS) + Reality + uTLS parmak izi | 12 g |
| F4.5 | Egress başına sağlık ve fallback zinciri (`auto` politikası) | 3 g |
| F4.6 | Interop: Xray/sing-box sunucuya karşı 6 senaryo, throughput ≥ dpi baseline | 4 g |
| F4.7 | Yasal not: barındırılan çıkış hizmeti yok, yalnız istemci; 5651 sorumluluğu | 1 g |
| F4.8 | (Opsiyonel, ayrı faz) Hysteria2/QUIC | — |

**Çıkış kriteri:** SOCKS5 ile herhangi bir Xray sunucusu üzerinden 200; Reality sunucusuyla el sıkışma + veri; mevcut WARP/dpi regresyonu bozulmuyor; sırlar (UUID, anahtar) loglarda yok.

**Not:** Reality, mevcut TLS ClientHello üretiminin üzerine kurulur — `TlsFrag` altyapısı burada avantaj.

---

### F5 — Ürünleşme (20 iş günü, v2.1)

| ID | İş | Efor |
|---|---|---|
| F5.1 | Kod imzalama (Azure Trusted Signing), SmartScreen itibar takibi | 3 g |
| F5.2 | MSI/Inno kurulum: servis kaydı, sessiz kurulum, kaldırmada artık temizliği | 4 g |
| F5.3 | İmzalı otomatik güncelleme (manifest + Ed25519 imza) | 4 g |
| F5.4 | `--doctor`: rota/adaptör/sürüm/olay/pcap örneği toplayan tanı paketi | 2 g |
| F5.5 | ARM64 derleme + `wintun` arm64 + CI matrisi | 3 g |
| F5.6 | Operatör el kitabı, destek akışı, sürüm notu şablonu | 2 g |
| F5.7 | Gizlilik: telemetri yok beyanı, loglarda PII temizliği | 2 g |

**Çıkış kriteri:** İmzalı `cable.exe` SmartScreen uyarısı vermeden kuruluyor; ARM64 cihazda selftest 51/51; güncelleme imza doğrulaması başarısızsa reddediyor.

---

## 6. Test ve CI mimarisi

| Katman | Ne | Nerede | Süre |
|---|---|---|---|
| L0 | Vektörler (RFC 7693/8439/7748, Noise, DNS, TLS bölme, 12 TCP senaryosu) | `--selftest` | < 3 s |
| L1 | Birim: `Ip`, `TcpWire`, `DnsWire`, `MiniJson`, `ScopeFile` | yeni `test/unit` | < 10 s |
| L2 | Loopback e2e: Python WG eşi, TCP koşumu, DNS | `test/reference_wg.py` | ~30 s |
| L3 | VM kabul: Win10 1809 + Win11 25H2, temiz snapshot, `acceptance.ps1` | Hyper-V | ~10 dk |
| L4 | Saha: 3 ISP × {dpi, warp, v6} matrisi | fiziksel hat | elle |
| L5 | Kaos/sızıntı: `leaks.ps1`, `kill -9`, ağ değişimi, 24 s soak | nightly | ~30 dk |

**CI kapıları (her PR):** derleme uyarısız (warn:4) · selftest 51/51 · bench eşiği · `check_docs` · L1 birim.
**Gecelik:** L2 + L5 kısa · **Haftalık:** L3 VM matrisi + 24 s soak.

Bugünkü boşluk: L1, L2, L3 hiç yok; L0 ve L5 elle çalışıyor.

---

## 7. KPI ve performans bütçesi

| Metrik | Bugün | v1.1 | v1.3 | v2.1 |
|---|---|---|---|---|
| Açılış (connect → canlı tünel) | 420 ms | ≤ 350 ms | ≤ 300 ms | ≤ 250 ms |
| RAM, 50 akış | 45–55 MB | ≤ 60 MB | ≤ 60 MB | ≤ 65 MB |
| RAM, 1000 akış | ölçülmedi | — | ≤ 120 MB | ≤ 120 MB |
| Boşta CPU | %0 | ≤ %1 | ≤ %1 | ≤ %1 |
| AEAD | 120.6 MB/s | ≥ 120 | ≥ 150 | ≥ 180 |
| Eşzamanlı akış | 200/50 paralel | 500 | 1000 | 1000 |
| Selftest vektörü | 51 | 63 | 75 | 85 |
| Sızıntı testi | 0 | 12/12 | 18/18 | 18/18 |
| 24 s soak | yok | var | 0 çökme | 0 çökme |
| Kaynak ↔ ikili farkı | 10 dosya | 0 | 0 | 0 |
| CI | yok | yeşil | yeşil | yeşil |

Her sayı `test/results/*.json` olarak commit edilir; belgedeki iddia yalnız bu dosyadan gelir (stonefish'teki `check_numbers.py` disiplininin aynısı).

---

## 8. Riskler

| Risk | Olasılık | Etki | Önlem | Erken uyarı |
|---|---|---|---|---|
| Wintun bakımsız kalır / Windows'ta kırılır | Orta | Yüksek | `TunDevice` arayüzünün arkasında tut; WinDivert/NDIS yedeği için 3 günlük spike | Yeni Windows Insider'da TUN testi |
| Cloudflare WARP'ı kapatır/değiştirir | Orta | Yüksek | F4 (Reality) yedek yol; uç listesi güncellenebilir | Probe başarı oranı düşüşü |
| ISP DPI evrimi (bölme yakalanır) | Yüksek | Orta | F3.4 varyant matrisi; Reality'ye geçiş | Discord 200 → RST artışı |
| Tek geliştirici / bus factor | Yüksek | Yüksek | CI, doküman, `--doctor`, tek komut kurulum | — |
| Kapsam kayması (motor → VPN ürünü) | Orta | Orta | Bölüm 9 (yapılmayacaklar) sözleşme sayılır | — |
| C# 5 tavanı bakımı zorlaştırır | Orta | Orta | D4 kararı; Roslyn yalnız derleme zamanında | — |
| İmza maliyeti / yenileme | Düşük | Orta | D5; Azure Trusted Signing aylık | — |
| Yasal (5651, barındırılan çıkış) | Düşük | Yüksek | Yalnız istemci yazılımı; sunucu barındırma yok | — |
| AV/EDR yanlış pozitifi | Orta | Orta | İmza + itibar; kurulumda açıklayıcı adım | Kullanıcı raporları |
| Ölçümsüz iddia (pazarlama > kanıt) | Orta | Orta | `check_docs` + results JSON | README'de kaynaksız sayı |

---

## 9. Bilinçli yapılmayacaklar (en az 2 sürüm)

- Telefonun kendi trafiğini tünellemek (VpnService) — NestOfNET Mobile ayrı karar.
- Linux/macOS sürümü — wintun + WFP tasarımın parçası.
- Gelen bağlantı / sunucu rolü.
- Barındırılan çıkış hizmeti, hesap sistemi, ücretlendirme.
- Router/OpenWrt paketi.
- sing-box'ın tam şema uyumluluğu — desteklenen alt küme yazılı, dışı **sesli hata** verir (sessiz yanlış yapılandırma yasak).

---

## 10. İlk 10 gün (S0 + F1 başlangıcı)

| Gün | İş | Doğrulama |
|---|---|---|
| 1 | Vendor 10 dosyayı standalone'a taşı, `git diff` incele | `build.ps1 -Selftest` 51/51; fark yalnız beklenen |
| 2 | NestOfNET'i alt modüle çevir, `cable.exe` SHA-256'sını sürüme yaz | `EnsureCable` gömülü ikiliyi doğrular |
| 3 | CI: derle + selftest + bench eşiği | İlk yeşil koşu |
| 4 | `VERSION` + `/v1/status` `build` alanı + `check_docs.ps1` | README sayıları geçer |
| 5 | v1.0.1 release: zip + SHA256SUMS + sürüm notu | Etiket yayında |
| 6 | `test/leaks.ps1` iskeleti: v6 site + v6 DNS + kill -9 | 3 senaryo kırmızı (beklenen) |
| 7 | F1.1 tasarım: WFP mi firewall mı; kural sahipliği ve geri alma | Tasarım notu `docs/` |
| 8 | F1.1 `--ipv6=block` uygulaması | v6 site artık açılmıyor, v4 bozulmuyor |
| 9 | F1.3 kill switch iskeleti + kural sahipliği testi | `kill -9` → 0 sızıntı |
| 10 | F1.2 DNS denetimi + leaks 6/12 | Kısmi yeşil, kalan iş listelenir |

Komutlar:

```powershell
cd C:\Users\Administrator\Desktop\cable-engine
powershell -ExecutionPolicy Bypass -File build.ps1 -Selftest
powershell -ExecutionPolicy Bypass -File test\acceptance.ps1   # yönetici + canlı hat
```

> `acceptance.ps1` ve `--run` rota tablosunu devralır; `test\takeover.ps1 -Stop` ile WarpCord/NestOfNET görevleri duraklatılmalı, sonra `-Restore`.

---

## 11. Ölçüm disiplini (tek cümle)

Bir sayı README'ye giriyorsa, o sayıyı üreten komut ve `test/results/` altındaki JSON aynı commit'te olmalı; olmuyorsa sayı belgeden çıkar.

---

### Ek: bu belgenin dayandığı kanıtlar

| Kanıt | Komut / dosya |
|---|---|
| Selftest 51/51, AEAD 120.6 MB/s | `dist\cable.exe --selftest` (2026-12-11) |
| İkili boyutu 158.208 B | `dist\cable.exe` |
| 10 dosya kayması | Normalize edilmiş içerik karşılaştırması, `src/` ↔ `NestOfNET/cable-engine/src/` |
| IPv4-only | `src/Net/Ip.cs:24`, `src/Net/NetworkConfig.cs:154-159` |
| Fail-closed yok | `src/Engine/CableEngine.cs` durdurma yolu; firewall `NestOfNET/engine/src` |
| CI yok | `.github` dizini mevcut değil |
| Sürüm uyuşmazlığı | `--version` → `0.1.0`; README → `v1.0-C.E` |
