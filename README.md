# Cable Engine

**[Türkçe](README.tr.md)** | English

**A VPN/data-plane engine written from scratch in C# for Windows.** It replaces sing-box
inside [NestOfNET](https://github.com/Edipcm-hash/NestOfNET) (the successor of WarpCord and
NetCord), but it is a standalone project with no dependency on any app.

Version **2.0.0** · MIT · Windows 10 1809+ / 11 (x64) · .NET Framework 4.8 · no SDK, no NuGet,
no Python, no downloads at install time.

```
Cable Engine --run --mode dpi --scope curl.exe
  curl https://discord.com/api/v9/gateway   -> HTTP 200 · 126 ms
  nslookup discord.com 1.1.1.1              -> 162.159.137.232  (poisoning bypassed)
  Discord client (real, D:\Discord)         -> [GatewaySocket] [CONNECTED]
```

---

## 1. What problem does it solve?

NestOfNET used to ship **sing-box** as its data plane. That worked, but it meant:

| Problem with sing-box | What Cable Engine does instead |
|---|---|
| 33 MB download (82 MB unpacked) on first connect | **nothing to download** — a 147 KB `cable.exe` ships with the app |
| GPL-3.0 code inside an MIT project | **MIT only**, written here; no third-party binary |
| a JSON config file per connection, validated by spawning `sing-box check` | typed profile, no config files |
| a Clash API on a second port for traffic and top apps | the same process reports its own telemetry |
| an unstable third-party binary that antivirus and Smart App Control like to block | one signed-able executable you build yourself |
| WARP endpoint probing by starting a full sing-box process per candidate | probing happens inside the engine, a few milliseconds |

The goal was never "a VPN". It is a **split tunnel**: only the processes and domains you list
go through the tunnel, everything else keeps the normal route and the real IP.

## 2. What it does

- **Split tunnel by process and by domain.** The Windows TCP/UDP owner tables map a captured
  connection back to the image path that opened it; a connection is tunneled when its process,
  its path prefix, its domain, or (optionally) "everything" matches the scope.
- **Two egress modes**
  - `dpi` — the TLS ClientHello is rewritten into **two TLS records**, cut in the middle of the
    SNI, sent 3 ms apart. The ISP filter never sees a complete host name, no driver is needed
    and the IP is not hidden.
  - `warp` — a from-scratch **WireGuard** client (Noise_IKpsk2, BLAKE2s, ChaCha20-Poly1305,
    X25519, Cloudflare `reserved` bytes, keepalive/rekey) carries IP packets to Cloudflare WARP.
- **DNS that cannot be poisoned.** UDP/53 is intercepted, resolved over DoH *through the
  tunnel*, cached by TTL, and the answers are tagged so a domain rule can match later
  connections to that address.
- **Fail-closed (`--fail-closed`).** While the tunnel is up, each scoped program is blocked on
  the *physical* interface by a firewall rule, so its only path is the TUN. The engine binary
  itself is exempt (its dialer owns the NIC). If the engine is killed the routes disappear but
  the rules stay, which is the point: the app cannot fall back to the real line. The next start
  replaces the rules (`Cable-Block-*`) and a clean stop removes them.
- **IPv6 is captured, not leaked.** With `--ipv6 block` the TUN adapter gets `::/1` and
  `8000::/1` plus a capture address, and every v6 packet is answered with a TCP RST or an
  ICMPv6 port unreachable. A scoped app cannot silently leave on the real v6 line: it fails in
  about a second and falls back to v4. `v6Rejected` in `/v1/status` counts them.
- **UDP.** Discord voice and QUIC: packet NAT into WireGuard in `warp` mode, a physical socket
  per flow in `dpi` mode.
- **Kernel-grade TCP on the internet leg.** In `warp` mode the app's TCP is terminated locally,
  then re-originated by the Windows stack bound to the WARP address that lives on the TUN
  adapter. Congestion control, SACK, retransmission, PMTUD never leave the kernel; the engine
  only moves packets in and out of WireGuard.
- **Self-contained telemetry.** Per-second rx/tx with a 60-point history, a latency probe every
  15 s, active connection count, per-application traffic, event log — no Clash API.
- **A JSON control API on loopback** so a GUI or a script can start, stop, retarget and watch it.

## 3. Architecture

```
                    TUN adapter (wintun, MTU 1280)
  172.20.0.1/30  ── capture: apps' packets
  WARP /32       ── egress: our own sockets, told apart by source address
        │
        ▼
   PacketPump ──► TcpStack   (SYN-ACK, windows, RTO, FIN/TIME_WAIT)
        │             └── Relay ──► dialer: frag (TLS split) │ direct │ warp
        ├──► UdpRelay   ──► DNS hijack (DoH) │ packet NAT │ socket
        └──► WireGuardTunnel  (warp mode, inner packets in both directions)
```

| Folder | Contents |
|---|---|
| `src/Wg` | BLAKE2s, HMAC/HKDF, ChaCha20-Poly1305, X25519, Noise handshake, transport, replay window |
| `src/Tun` | wintun P/Invoke, adapter/session, MTU, LUID↔index |
| `src/Tcp` | TCP wire format and the terminator state machine |
| `src/Net` | IPv4/UDP/TCP build+parse, egress streams, dialers, TLS fragmenter, process lookup, routes, UDP NAT |
| `src/Dns` | DNS wire format and the DoH resolver |
| `src/Engine` | profile, scope rules, routes, telemetry, the tunnel lifecycle |
| `src/Host` | loopback JSON control host |
| `test/` | acceptance matrix, soak, Python reference implementations, takeover helper |

### The two legs

The important design decision: **the app-facing leg and the internet leg are different TCP
connections**. The app's TCP is terminated by `TcpStack` on a local link (RTT ≈ 0, no loss), so
a simple stack is enough. The internet leg is dialed by the mode's dialer — for WARP through the
kernel, for DPI by our own fragmenting dialer. This is why the engine does not need a
congestion-control implementation.

## 4. Modes and scope

| Mode | When | IP hidden | Notes |
|---|---|---|---|
| `warp` | Cloudflare WARP answers | yes | WireGuard, UDP/voice tunneled |
| `dpi` | WARP blocked (some Turkish ISPs) | no | TLS record splitting, no driver |
| `auto` | default | — | probes WARP endpoints; falls back to `dpi` |

Scope rules, in order: `allApps` → domain suffix → process image name → executable path prefix.
`scope.json` from NestOfNET is read as is (`allApps`, `processNames`, `domainSuffixes`,
`pathRegexes`; the regexes are literal path prefixes).

### Outbounds

By default scoped traffic leaves through the mode (`warp` or `dpi`). A profile can name a
different outbound for that leg — the capture side, the TCP terminator and the scope rules do
not change:

| URI | What it dials |
|---|---|
| `direct://` | the physical NIC, no tunnel |
| `dpi://` | the in-process TLS fragmenter |
| `warp://` | WireGuard to Cloudflare WARP |
| `socks5://user:pass@host:1080` | SOCKS5; domain targets are resolved by the proxy |
| `http://user:pass@host:8080` | HTTP CONNECT, optional Basic proxy auth |
| `vless://uuid@host:443?security=tls&sni=example.com&insecure=1` | VLESS over TCP, optional TLS |

```bat
cable.exe --run --outbound "vless://...@server:443?security=tls&sni=server" --scope Discord.exe
cable.exe --egress-test "socks5://127.0.0.1:1080" --target 127.0.0.1:9001
```

`--egress-test` proves one outbound end to end without TUN, routes or administrator rights; the
CI matrix runs it for SOCKS5 (address, domain, auth), HTTP CONNECT (plain, auth) and VLESS
(TCP, TLS), plus two cases that must fail. Passwords and UUIDs never appear in logs or status.
REALITY and WebSocket are refused loudly instead of approximated: half an implementation would
look encrypted and not be.

Several outbounds form a failover chain: they are tried in order and the first success wins.

```bat
cable.exe --outbound "socks5://127.0.0.1:1080" --outbound "vless://uuid@backup:443?security=tls"
cable.exe --outbound-file outbounds.txt
```

The file takes one URI per line, an optional `name | uri`, and `#` comments. A whole-file base64
blob — what a subscription link returns — is decoded first.

## 5. Build

The C# compiler that ships with .NET Framework 4.x is enough:

```bat
build.ps1                 :: dist\cable.exe
build.ps1 -Selftest       :: build + 51 vector checks
```

## 6. Run

```bat
cable.exe --host --port 9098 --adapter NestOfNET --scope-file scope.json
cable.exe --run --mode dpi --scope curl.exe
cable.exe --probe [--json] [--ports 2408,500]
cable.exe --udp-test stun.l.google.com 19302
cable.exe --dns-test discord.com
cable.exe --wgtest <host:port> <peerKeyBase64> [--echo]
cable.exe --tun-test          :: adapter, address, route and capture proof
cable.exe --dpi-test --full   :: data plane test against a pinned target
```

### sing-box compatibility

`cable.exe run -c config.json` starts the tunnel from a sing-box config — the subset WarpCord
and NetCord generate (TUN inbound, WireGuard endpoint, DoH DNS, domain/process/path rules,
`final`). `cable.exe check -c config.json` validates it and `cable.exe version` answers the
version. That is why the legacy apps only had to replace `bin\sing-box.exe` with this binary:
their config builder, scheduled tasks, status scripts and GUI keep working unchanged.

### Control API

`127.0.0.1:<port>`, optional `X-Cable-Token` header.

| | |
|---|---|
| `GET /v1/status` | mode, adapter, TUN, connections, packets, bytes, rates, 60-point history, latency samples, per-app traffic, events |
| `GET /v1/events` | last 50 log lines |
| `POST /v1/command` | `{"action":"connect\|disconnect\|set-mode\|set-scope\|shutdown","mode":"auto\|warp\|dpi"}` |

## 7. Verification

Everything below was measured on Windows 11 25H2, x64, on a Turkish ISP line.

| Check | Result |
|---|---|
| `--selftest` | **51/51** — RFC 7693/8439/7748 vectors, Noise loopback, TLS split shape, DNS wire, 12 TCP state-machine scenarios |
| WireGuard interop | initiation **byte-identical** to an independent Python implementation; handshake, keepalive and data echo against an independent Python responder |
| Acceptance matrix (`test/acceptance.ps1`) | **10/10** — Discord API 200 (120–190 ms), unscoped app keeps the real IP, DNS poisoning bypassed, UDP/STUN, health, telemetry, RAM 45 MB, idle CPU 0%, clean teardown |
| Real Discord client | `[GatewaySocket] [READY]` through the tunnel |
| Long soak | 117/117 HTTP 200 over 8 minutes, avg 95 ms, 134 flows |
| Concurrency | 200 requests at 50 parallel: 200/200, 2.3 s, RAM 55 MB |
| Startup | **420 ms** from `--connect` to a live tunnel |
| Crash recovery | `kill -9` then reconnect: stale routes cleaned automatically |
| AEAD throughput | ~124 MB/s |

## 8. Limits and roadmap

- **IPv6** is captured and either refused (`--ipv6 block`, the safe default posture) or
  tunnelled (`--ipv6 tunnel`, TCP and UDP over the direct/fragmenting egress). Two gaps
  remain: **WARP mode has no inner v6** yet (the flow is refused, never leaked), and the
  egress path was proved on loopback/synthetic packets because this line has no IPv6.
- **WARP mode could not be verified live** on the development line: all 12 endpoint/port pairs
  (2408/500/1701/4500) returned zero datagrams. The WireGuard core is verified against an
  independent peer; the WARP path needs a line where Cloudflare answers.
- One peer, no inbound connections, no cross-site roaming.
- Windows only: wintun + `IP_UNICAST_IF` are part of the design.
- The engine deploys `wintun.dll` (signed, permissively licensed by wintun.net) next to itself.

## 9. License

MIT. Not affiliated with WireGuard (a registered trademark of Jason A. Donenfeld), Cloudflare
or Discord. Use it within the laws of your country.


