# Cable Engine

**[Türkçe](README.tr.md)** | English

![license](https://img.shields.io/badge/license-MIT-blue)
![platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-lightgrey)
![tests](https://img.shields.io/badge/tests-76%2F76-brightgreen)

**A tunnel and data-plane engine written from scratch in C# for Windows.** It replaces sing-box
inside [NestOfNET](https://github.com/Edipcm-hash/NestOfNET) and stands on its own: one
executable plus the signed wintun driver, no download, no config files.

**2.0.0** · MIT · Windows 10 1809+ / 11 (x64) · .NET Framework 4.8 · no SDK, no NuGet, no Python.

```
Cable Engine --run --mode dpi --scope curl.exe
  curl https://discord.com/api/v9/gateway   -> HTTP 200 · 126 ms
  nslookup discord.com 1.1.1.1              -> 162.159.137.232  (poisoning bypassed)
  Discord client (real, D:\Discord)         -> [GatewaySocket] [CONNECTED]
```

> **New in 2.0.0:** your own server (SOCKS5 · HTTP CONNECT · VLESS/TLS), failover chains and
> profile files, IPv6 capture and tunnel mode, and a fail-closed kill switch.

![Architecture](docs/images/architecture-en.svg)

---

## 1. What problem does it solve?

NestOfNET used to ship **sing-box** as its data plane. It worked, but it meant a 33 MB
download on first connect, GPL-3.0 code inside an MIT project, a JSON config per connection
validated by spawning a process, a second port for the Clash API, and an unsigned third-party
binary that antivirus likes to block.

Cable Engine does the same job with one 200 KB executable built from this repository. The goal
was never "a VPN": it is a **split tunnel** — only the processes and domains you list go
through the tunnel, everything else keeps the normal route and the real IP.

## 2. What it does

- **Split tunnel by process and domain.** Windows owner tables map a captured connection back
  to the image that opened it; domain rules match DNS answers and TLS SNI.
- **Two capture modes** — `dpi` splits the TLS ClientHello around the SNI (defeats a
  name-based filter, no driver, IP visible) and `warp` runs a from-scratch WireGuard client to
  Cloudflare WARP (IP hidden).
- **Bring your own server.** SOCKS5, HTTP CONNECT and VLESS over TCP/TLS, with a failover
  chain and a profile file (or a base64 subscription blob) to keep several servers.
- **IPv6 without a leak.** `--ipv6 block` captures v6 and answers with a RST/ICMPv6 refusal;
  `--ipv6 tunnel` carries v6 TCP and UDP through the tunnel, including inside WARP when the
  account holds a v6 address.
- **Fail-closed.** `--fail-closed` blocks each scoped program on the physical interface, so a
  crash leaves it unable to fall back to the real line.
- **DNS that cannot be poisoned.** UDP/53 is intercepted, resolved over DoH *through the
  tunnel*, cached by TTL, and tagged so a domain rule can match later connections.
- **Self-contained telemetry and a JSON control API** on loopback — no Clash, no second port.
- **sing-box compatibility** for the subset the legacy apps generate: replace `sing-box.exe`
  with `cable.exe` and their config builder, tasks and GUI keep working.

## 3. Quick start

```bat
build.ps1                 :: dist\cable.exe
build.ps1 -Selftest       :: build + 76 vector checks
```

Put `wintun.dll` next to `cable.exe` (or pass `--wintun <path>`), then run as administrator:

```bat
cable.exe --run --mode auto --scope Discord.exe --hold 60
```

Verify from a second window:

```bat
curl.exe https://discord.com/api/v9/gateway     :: 200 through the tunnel
curl.exe https://api.ipify.org                  :: your real IP (not scoped)
```

![cable.exe --help --lang en](docs/images/help-en.png)

`cable.exe --help` prints every command. The CLI speaks Turkish by default; `--lang en` (or the
`CABLE_LANG=en` environment variable) switches the operator-facing output to English. The full
guide is [docs/USAGE.md](docs/USAGE.md).

## 4. Using it

### Modes

| Mode | What it does | IP hidden | When |
|---|---|---|---|
| `warp` | WireGuard to Cloudflare WARP | yes | WARP answers on your line |
| `dpi` | TLS record splitting around the SNI | no | WARP is blocked |
| `auto` | probes WARP, falls back to `dpi` | — | default |

### Scope

Rules run in order: `allApps` → domain suffix → process image name → executable path prefix →
direct. `scope.json` from NestOfNET is read as is:

```json
{
  "allApps": false,
  "processNames": ["Discord.exe", "brave.exe"],
  "domainSuffixes": ["discord.com"],
  "pathRegexes": ["C:\\\\Program Files\\\\BraveSoftware\\\\"]
}
```

### Your own server

| URI | Dialer |
|---|---|
| `socks5://user:pass@host:1080` | SOCKS5 (RFC 1928/1929); domain targets stay unresolved locally |
| `http://user:pass@host:8080` | HTTP CONNECT + optional Basic auth |
| `vless://uuid@host:443?security=tls&sni=host` | VLESS over TCP, optional TLS |

```bat
cable.exe --run --scope Discord.exe --outbound "vless://UUID@server:443?security=tls&sni=server"
cable.exe --outbound "socks5://127.0.0.1:1080" --outbound "vless://UUID@backup:443?security=tls"
cable.exe --outbound-file outbounds.txt
```

Multiple outbounds are a failover chain: tried in order, first success wins. The file takes one
URI per line, an optional `name | uri`, and `#` comments; a whole-file base64 blob (a
subscription link) is decoded first.

![failover chain](docs/images/chain-en.png)

Prove one outbound without TUN, routes or admin rights:

```bat
cable.exe --egress-test "socks5://127.0.0.1:1080" --target 127.0.0.1:9001
```

REALITY and WebSocket are refused loudly instead of approximated: half an implementation would
look encrypted and not be.

### IPv6

```bat
cable.exe --run --scope Discord.exe --ipv6 block     :: capture + refuse, no leak
cable.exe --run --scope Discord.exe --ipv6 tunnel    :: v6 TCP/UDP through the tunnel
```

`--status` shows `v6Rejected` in block mode and `v6Tunneled` in tunnel mode. WARP carries v6
when the account holds a v6 address; without one those flows are refused, never leaked.

### Fail-closed

```bat
cable.exe --run --scope Discord.exe --fail-closed
```

Scoped programs are blocked on the physical interface by `Cable-Block-*` rules; the TUN stays
the only way out. A clean stop removes them, a crash leaves them — which is the point. Emergency
cleanup:

```powershell
Get-NetFirewallRule -DisplayName 'Cable-Block-*' | Remove-NetFirewallRule
```

### Host mode and the control API

```bat
cable.exe --host --port 9098 --token <secret> --scope-file scope.json
curl -s -X POST http://127.0.0.1:9098/v1/command -d "{\"action\":\"connect\",\"mode\":\"auto\"}"
curl -s http://127.0.0.1:9098/v1/status
```

`GET /v1/status`, `GET /v1/events`, `POST /v1/command` (`connect`, `disconnect`, `set-mode`,
`set-scope`, `shutdown`). Loopback only, optional `X-Cable-Token`.

### sing-box compatibility

```bat
cable.exe run -c config.json      :: TUN inbound + WireGuard endpoint + DoH + rules
cable.exe check -c config.json    :: validate, no system changes
cable.exe version
```

## 5. Verification

Everything below was measured on Windows 11, x64, on a Turkish ISP line.

| Check | Result |
|---|---|
| `--selftest` | **76/76** — RFC 7693/8439/7748 vectors, Noise loopback, TLS split shape, DNS wire, TCP state machine, IPv6 TCP/UDP, WARP v6 mapping |
| Egress matrix (`test\egress.ps1`) | **12/12** — SOCKS5 (address/domain/auth), HTTP (plain/auth), VLESS (TCP/TLS), chain failover, file import, two negative cases |
| IPv6 tunnel (`test\ipv6.ps1`) | **7/7** — capture routes, packets reaching the stack, fast refusal, v4 intact |
| Leak matrix (`test\leaks.ps1`) | **10/10** — v6 blocked, DNS poisoning bypassed, no routes left |
| Fail-closed (`test\killswitch.ps1`) | **7/7** — rule survives `kill -9`, app cannot reach the real line |
| Acceptance (`test\acceptance.ps1`) | **10/10** — Discord 200, real IP outside scope, RAM 45 MB, idle CPU 0% |
| Startup | **420 ms** from connect to a live tunnel |

![selftest](docs/images/selftest.png)

*The vector suite prints its check names in Turkish; the pass counts and timings are language-neutral.*

## 6. Build and test

The C# compiler that ships with .NET Framework 4.x is enough:

```bat
build.ps1                 :: dist\cable.exe
build.ps1 -Selftest       :: 76 vector checks
build.ps1 -Bench          :: AEAD throughput
```

CI (`.github/workflows/ci.yml`) runs the build, the vector suite, an AEAD floor and the egress
matrix on every push.

```bat
powershell -ExecutionPolicy Bypass -File test\egress.ps1     :: no admin needed
powershell -ExecutionPolicy Bypass -File test\acceptance.ps1 :: admin + live line
```

## 7. Limits

- **WARP mode could not be verified live** on the development line: all 12 endpoint/port pairs
  returned zero datagrams. The WireGuard core is verified against an independent peer.
- **IPv6** is blocked or tunnelled (TCP + UDP), including inside WARP when the account has a
  v6 address. The WARP v6 half is proved synthetically: this line has neither WARP nor IPv6.
- **REALITY, WebSocket and Hysteria2** are not implemented; they are refused, not faked.
- One peer, no inbound connections, no cross-site roaming.
- Windows only: wintun + `IP_UNICAST_IF` are part of the design.
- `wintun.dll` is deployed next to the binary (signed, permissively licensed).

## 8. Documentation

| Document | Contents |
|---|---|
| [docs/USAGE.md](docs/USAGE.md) | operator guide: scope, modes, outbounds, IPv6, fail-closed, API, troubleshooting |
| [docs/KULLANIM.md](docs/KULLANIM.md) | the same guide in Turkish |
| [DESIGN.md](DESIGN.md) | why the two legs are separate, the packet path, the state machines |
| [docs/YOL-HARITASI.md](docs/YOL-HARITASI.md) | development roadmap (Turkish) |
| [docs/INTEGRATION.md](docs/INTEGRATION.md) | NestOfNET integration contract |
| [CHANGELOG.md](CHANGELOG.md) | release history |

## 9. License

MIT. Not affiliated with WireGuard (a registered trademark of Jason A. Donenfeld), Cloudflare
or Discord. Use it within the laws of your country.
