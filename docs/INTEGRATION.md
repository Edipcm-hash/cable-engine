# Cable Engine ↔ NestOfNET entegrasyon sözleşmesi

Bu belge, onay sonrası yapılacak adaptasyonun sözleşmesidir. Amaç: NestOfNET'in veri düzlemini
sing-box'tan Cable Engine'e taşımak; kontrol düzlemi (host, GUI, görevler) aynı kalsın.

## 1. Süreç modeli

Bugün (sing-box):

```
NestOfNETHost (SYSTEM) ──► sing-box.exe run -c config.json  (alt süreç)
                          └─ Clash API 9099 (trafik) · TUN NestOfNET · log dosyası
```

Sonra (Cable Engine):

```
NestOfNETHost (SYSTEM) ──► cable.exe --host --port 9098 --token <X-Cable-Token>
                                     --scope-file C:\ProgramData\NestOfNET\scope.json
                          ├─ TUN "Cable" (172.20.0.1/30, MTU 1280, WARP adresi dahil)
                          ├─ JSON kontrol API (loopback + jeton)
                          ├─ DoH ile DNS kaçırma · UDP NAT · kendi TLS parçalayıcısı
                          └─ WARP modunda kendi WireGuard'ı
```

Alt süreç yine var (çökme izolasyonu ve SYSTEM görevinden başlatma kolaylığı için), ama artık
*yapılandırma dosyası ve Clash API yok*: host, `--scope-file` ile aynı `scope.json`'u okur ve
durumu JSON'dan alır.

## 2. Kontrol API'si

`127.0.0.1:<port>`, isteğe bağlı `X-Cable-Token` başlığı.

| Yöntem | Yol | Gövde / yanıt |
|---|---|---|
| GET | `/v1/status` | aşağıdaki şema |
| GET | `/v1/events` | son 50 olay satırı (`["07:03:48 tünel başladı ...", ...]`) |
| POST | `/v1/command` | `{"action":"connect","mode":"auto"}` → `{"ok":true,"mode":"dpi","status":{...}}` |
| | | `{"action":"disconnect"}` |
| | | `{"action":"set-mode","mode":"warp"}` |
| | | `{"action":"set-scope","processes":"Discord.exe,brave.exe","domains":"discord.com","allApps":false}` |
| | | `{"action":"shutdown"}` |

`/v1/status` şeması (NestOfNET `Snapshot` alanlarıyla eşleme):

```json
{
  "app": "CableEngine", "version": "0.1.0", "port": 9098,
  "running": true, "mode": "dpi", "adapter": "Cable", "tun": "172.20.0.1/30",
  "healthy": true, "connections": 5, "tcpTotal": 12,
  "packetsIn": 420, "packetsOut": 446, "bytesUp": 1024, "bytesDown": 4096,
  "rxBps": 0, "txBps": 0, "history": [0, 120, 340, ...],
  "latencyMs": 16, "latencySamples": [16, 17, 16],
  "handshakeMs": -1, "endpoint": "", "error": "",
  "events": ["..."]
}
```

| NestOfNET alanı | Cable Engine kaynağı |
|---|---|
| `healthy` | `healthy` (WARP'ta WG oturumu, DPI'da son ölçüm) |
| `latency` | `latencyMs` + `latencySamples` |
| `traffic.rx/tx` | `bytesUp/bytesDown`, `rxBps/txBps`, `history` |
| `tun.rxBytes/txBytes` | TUN sayaçları (paket sayaçları da var) |
| `mode`, `modeLabel` | `mode` (`auto` seçimi host tarafında) |
| `endpoint` | yalnız WARP modunda dolu |
| `dns.ok/ms` | ölçüm başarısı `latencyMs` ve `error` ile temsil edilir |
| `host.running/pid` | süreç sağ olduğu sürece; ayrıca `/v1/status` yanıtı |
| Clash `/connections` (top apps) | **yok**: akış tablosu host tarafında tutulacak (aşağıya bak) |

## 3. Kaldırılacaklar (NestOfNET tarafı)

- `engine/src/ConfigBuilder.cs` — JSON config üretimi ve `sing-box check`.
- `SystemAccess.EnsureBinaries` içindeki **sing-box indirme** yolu (wintun.dll kalıyor).
- Clash API istemcisi (`/connections`, 9099 portu) ve `ClashPort`/`ClashSecret` alanları.
- `Runtime.SingBox` süreç alanı; yerine `cable.exe --host` süreci.
- `ConfigBuilder.Tunnel` çağrıları; yerine `--scope-file` + `connect` komutu.

## 4. Eklenecekler

- `EngineSettings`'e `"engine": "cable"` (varsayılan) — geri dönüş için `"singbox"`.
- `CableClient` (host tarafı): `Start/Stop/Status/Command` + jeton; 1 saniyelik durum yoklaması
  yerine 500 ms'lik `/v1/status` (loopback, <2 ms).
- Akış tablosu için host tarafında son N saniyenin tünel paket sayaçlarından türetilen
  "en çok trafik" listesi (Clash'in yerine); süreç bazlı liste sonraki sürümde.
- Gözcü: `cable.exe` süreci ölmüşse `--host` yeniden başlatılır; rotalar yeni başlatmada
  otomatik temizlenir (test edildi: çökme sonrası 200).

## 5. Devralma

`NestOfNETHost` bugün WarpCord/NetCord görevlerini duraklatıyor. Cable Engine rota tablosunun
sahibi olduğu için bu adım korunmalı; eski `sing-box` süreçleri artık başlatılmadığından
devralma yalnız görev duraklatma + TUN adaptörü bekleme olarak kalır.

## 6. Geçiş adımları ve testler

1. `cable.exe` derlenir ve `dist\` içine konur (build.ps1 sırasında).
2. `Runtime` : `--host` başlat → `/v1/status` hazır olana kadar bekle (<= 1.5 s) → `connect`.
3. Kabul: `test/acceptance.ps1` 10/10; NestOfNET `--selftest` 72/72 korunmalı (config testleri
   kaldırılacaksa sayı güncellenir); canlı: Discord + tarayıcı + ses.
4. Geri dönüş: `engine: singbox` ayarı eski yolu çalıştırır (bir sürüm boyunca tutulur).

## 7. Ayrı repo yayını (onay sonrası)

`cable-engine/` kendi deposu olarak taşınır: `README.md`, `DESIGN.md`, `PROGRESS.md`, `LICENSE`
(MIT), `build.ps1`, `src/`, `test/` (acceptance, soak, python referansları). CI: derleme +
`--selftest` (ağ gerektirmez) + `--tun-test` (yalnız Windows runner'da, admin işaretli iş).
NestOfNET deposu motoru alt modül ya da derleme çıktısı olarak tüketir.

