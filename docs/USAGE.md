# Using Cable Engine

This is the operator's guide: what to run, what it does, and how to prove it did it.
For the design rationale see [DESIGN.md](../DESIGN.md); for the release history see
[CHANGELOG.md](../CHANGELOG.md).

---

## 1. What you need

| | |
|---|---|
| OS | Windows 10 1809+ or Windows 11, x64 |
| Rights | Administrator for the TUN adapter, routes, firewall rules and DNS |
| Runtime | .NET Framework 4.8 (in-box) — no SDK, no NuGet, no Python |
| Extra file | `wintun.dll` next to `cable.exe`, or `--wintun <path>` |

Build once:

```bat
build.ps1                 :: dist\cable.exe
build.ps1 -Selftest       :: build + 76 vector checks
```

The binary is self-contained: `dist\cable.exe` plus `wintun.dll` is the whole product.

The CLI speaks Turkish by default. Add `--lang en` (or set `CABLE_LANG=en`) to any command for
English operator output; the vector suite prints its check names in Turkish either way.

---

## 2. First run: split tunnel by process

```bat
cable.exe --run --mode auto --scope Discord.exe --hold 60
```

What happens, in order:

1. `auto` probes the WARP endpoints; if none answer it falls back to `dpi`.
2. The `Cable` adapter appears with `172.20.0.1/30` and `0.0.0.0/1` + `128.0.0.0/1`
   pointing at it.
3. `Discord.exe` connections are captured, terminated locally by `TcpStack`, and sent
   out through the mode's dialer.
4. Everything else keeps the normal route and the real IP.

Verify from a second window:

```bat
curl.exe https://discord.com/api/v9/gateway     :: 200 through the tunnel
curl.exe https://api.ipify.org                  :: your real IP (not scoped)
nslookup discord.com 1.1.1.1                    :: the real address, not the poisoned one
```

`--hold 60` keeps the tunnel up for a minute; without it `--run` performs one pinned
HTTP request and exits.

> `--run` and the acceptance scripts take over the route table. Stop other tunnel
> products first (`test\takeover.ps1 -Stop`, `-Restore` to bring them back).

---

## 3. Scope: what goes through the tunnel

Rules are evaluated in this order:

1. `allApps` — everything except private addresses.
2. Domain suffix — matched from the DNS answer that the engine itself resolved (or the
   TLS SNI when it sees one).
3. Process image name — from the Windows TCP/UDP owner table, so a connection is
   attributed to the executable that opened it.
4. Executable path prefix — `scope.json`'s `pathRegexes`, used as literal prefixes.
5. Otherwise: direct, on the real line.

`scope.json` from NestOfNET is read as is:

```json
{
  "allApps": false,
  "processNames": ["Discord.exe", "brave.exe"],
  "domainSuffixes": ["discord.com", "discord.gg"],
  "pathRegexes": ["C:\\\\Program Files\\\\BraveSoftware\\\\"]
}
```

Live changes, without restarting the engine, through the control API:

```bat
curl -s -X POST http://127.0.0.1:9098/v1/command ^
  -H "Content-Type: application/json" ^
  -d "{\"action\":\"set-scope\",\"processes\":\"Discord.exe,curl.exe\",\"domains\":\"discord.com\"}"
```

---

## 4. Modes

| Mode | What it does | IP hidden | Use when |
|---|---|---|---|
| `warp` | from-scratch WireGuard to Cloudflare WARP | yes | WARP answers on your line |
| `dpi` | splits the TLS ClientHello around the SNI, no driver | no | WARP is blocked (some Turkish ISPs) |
| `auto` | probes WARP, falls back to `dpi` | — | default |

`dpi` defeats a name-based filter, it does not hide your address. If you need the
address hidden and WARP is blocked, use an outbound (next section).

---

## 5. Bring your own server (outbounds)

The capture side never changes; only the internet leg does.

| URI | Dialer |
|---|---|
| `direct://` | physical NIC, no tunnel |
| `dpi://` | in-process TLS fragmenter |
| `warp://` | WireGuard to WARP |
| `socks5://user:pass@host:1080` | SOCKS5, RFC 1928 + 1929, domain targets stay unresolved locally |
| `http://user:pass@host:8080` | HTTP CONNECT, optional Basic proxy auth |
| `vless://uuid@host:443?security=tls&sni=host&insecure=0` | VLESS over TCP, optional TLS |

```bat
cable.exe --run --scope Discord.exe --outbound "socks5://127.0.0.1:1080"
cable.exe --run --scope Discord.exe --outbound "vless://UUID@server:443?security=tls&sni=server"
```

Several outbounds form a failover chain — tried in order, first success wins:

```bat
cable.exe --outbound "socks5://127.0.0.1:1080" --outbound "vless://UUID@backup:443?security=tls"
cable.exe --outbound-file outbounds.txt
```

`outbounds.txt` takes one URI per line, an optional `name | uri`, and `#` comments. A
whole-file base64 blob (what a subscription link returns) is decoded first:

```
# yedekli profil
ev | socks5://127.0.0.1:1080
sunucu | vless://UUID@203.0.113.10:443?security=tls&sni=example.com
```

Prove one outbound without touching TUN, routes or admin rights:

```bat
cable.exe --egress-test "socks5://127.0.0.1:1080" --target 127.0.0.1:9001
cable.exe --egress-test "socks5://127.0.0.1:1080" --fallback "vless://UUID@backup:443?security=tls" --target 127.0.0.1:9001
```

REALITY and WebSocket are refused with an error instead of being approximated: a half
implementation would look encrypted and not be.

---

## 6. IPv6

| Flag | Behaviour |
|---|---|
| `--ipv6 off` (default) | v6 is not captured; v6 traffic keeps using the real line |
| `--ipv6 block` | `::/1` and `8000::/1` go to the TUN; every v6 packet is answered with a TCP RST or ICMPv6 port unreachable |
| `--ipv6 tunnel` | v6 TCP reaches the terminator, v6 UDP reaches the relay |

```bat
cable.exe --run --scope Discord.exe --ipv6 block     :: fail fast, no leak
cable.exe --run --scope Discord.exe --ipv6 tunnel    :: real v6 through the tunnel
```

Check it:

```bat
cable.exe --status | findstr v6
```

- `v6Rejected` grows in block mode, `v6Tunneled` in tunnel mode.
- WARP mode carries v6 when the account holds a v6 address (`addressV6`); without one those
  flows are refused, never leaked. WARP was not reachable from the development line, so that
  half is proved synthetically (`--selftest`, "warp6" checks).
- Tunnel mode needs a v6-capable line to complete the egress; the local half is
  proved by `--selftest` and `test\ipv6.ps1`.

---

## 7. Fail-closed

```bat
cable.exe --run --scope Discord.exe --fail-closed
```

While the tunnel runs, each scoped program is blocked on the **physical** interface by
a rule named `Cable-Block-*`; the TUN stays the only way out. The engine's own binary is
exempt, otherwise its dialer would be blocked too.

- Clean stop removes the rules.
- A crash (`kill -9`, power loss) leaves them, which is the point: the app cannot fall
  back to the real line.
- The next start removes stale rules before installing its own.
- If you ever need to remove them by hand:

```powershell
Get-NetFirewallRule -DisplayName 'Cable-Block-*' | Remove-NetFirewallRule
```

---

## 8. Host mode and the control API

The GUI/phone integration runs the engine as a host:

```bat
cable.exe --host --port 9098 --token <secret> --scope-file scope.json --adapter Cable
```

Loopback JSON API (send `X-Cable-Token` when a token is set):

| Method | Path | Body / answer |
|---|---|---|
| GET | `/v1/status` | mode, outbound, TUN, connections, packets, bytes, rates, 60-point history, latency, per-app traffic, `v6Rejected`, `v6Tunneled`, `failClosed`, `build` |
| GET | `/v1/events` | last 50 log lines |
| POST | `/v1/command` | `{"action":"connect","mode":"auto"}` · `{"action":"disconnect"}` · `{"action":"set-mode","mode":"warp"}` · `{"action":"set-scope","processes":"...","domains":"...","allApps":false}` · `{"action":"shutdown"}` |

```bat
curl -s -X POST http://127.0.0.1:9098/v1/command -d "{\"action\":\"connect\",\"mode\":\"auto\"}"
curl -s http://127.0.0.1:9098/v1/status
```

`cable.exe --status --port 9098` prints the same JSON from the terminal.

---

## 9. sing-box compatibility

The legacy apps only replace one file, so the engine speaks the subset they generate:

```bat
cable.exe run -c config.json      :: TUN inbound + WireGuard endpoint + DoH + rules
cable.exe check -c config.json    :: validate, no system changes
cable.exe version
```

Supported: `tun` inbound, `wireguard` endpoint (address, private key, peer, `reserved`,
keepalive), DoH DNS, `domain_suffix` / `process_name` / `process_path_regex` rules,
`final`. Everything else is refused with a message — a silently ignored option is worse
than a failed start.

---

## 10. Diagnostics

| Command | What it answers |
|---|---|
| `--selftest` | do the crypto, TCP and IPv6 vectors still pass? (no network) |
| `--egress-test <uri> --target host:port` | does this outbound carry bytes end to end? |
| `--dns-test <name> [--repeat N] [--parallel N] [--cold]` | is DoH resolving, and how fast? |
| `--udp-test <host> <port>` | does a UDP flow survive (STUN)? |
| `--tun-test` | adapter, address, route and capture proof |
| `--dpi-test --full` | full data plane against a pinned target |
| `--probe [--json] [--limit N] [--ports 2408,500]` | which WARP endpoints answer, without spawning processes |
| `--wgtest <host:port> <peerKey> [--echo]` | WireGuard handshake against an independent peer |
| `--bench [--seconds N]` | AEAD throughput |
| `--status [--port N]` | the running host's JSON |

Exit codes: `0` ok, `1` test failed, `2` usage, `7` runtime error.

`--lang en` switches the help and the `--egress-test` output to English; logs and the vector
suite keep their Turkish labels because a consistently Turkish log is easier to support than a
half-translated one.

---

## 11. Test scripts

| Script | Needs | What it proves |
|---|---|---|
| `test\egress.ps1` | nothing (loopback, no admin) | SOCKS5/HTTP/VLESS, chain, file import, 12 checks |
| `test\ipv6.ps1` | admin + wintun | v6 capture routes, packets reaching the stack, fast refusal |
| `test\leaks.ps1` | admin + wintun | v6 cannot leak; routes vanish on disconnect |
| `test\killswitch.ps1` | admin + wintun | rules survive `kill -9`, cleanup restores the line |
| `test\acceptance.ps1` | admin + live line | the 10 check product matrix |
| `test\soak.ps1`, `test\soak-long.ps1` | admin + live line | long-running stability |

```bat
powershell -ExecutionPolicy Bypass -File test\egress.ps1
```

---

## 12. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `tünel adresi bağlanamadı (DAD?)` | `wintun.dll` missing or blocked | put the signed DLL next to the exe, pass `--wintun`, check AV |
| `fiziksel ağ arayüzü bulunamadı` | no NIC with a gateway (VPN-only, metered adapter) | connect a normal interface first |
| Discord works, browser does not | browser not in scope | add `chrome.exe`/`brave.exe` or a domain rule |
| `auto` picks `dpi` | WARP does not answer on your line | expected; use `dpi` or an outbound |
| Everything fails after a crash | stale `/1` routes | restart the engine (it cleans them) or remove them by hand |
| v6 sites fail | `--ipv6 block` (by design) or WARP mode | use `--ipv6 tunnel`, or accept the refusal |
| Scoped app has no internet at all | `--fail-closed` rules left behind | `Get-NetFirewallRule -DisplayName 'Cable-Block-*' \| Remove-NetFirewallRule` |
| `HTTP 000` through `--egress-test` | wrong UUID/password or the server is down | check with the same URI in the vendor client |

Cleanup after a hard kill (run as administrator):

```powershell
Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1') } | Remove-NetRoute -Confirm:$false
Get-NetRoute -AddressFamily IPv6 | Where-Object { $_.DestinationPrefix -in @('::/1','8000::/1') } | Remove-NetRoute -Confirm:$false
Get-NetFirewallRule -DisplayName 'Cable-Block-*' | Remove-NetFirewallRule
```

---

## 13. Where things live

| Path | Contents |
|---|---|
| `src/Wg` | BLAKE2s, HMAC/HKDF, ChaCha20-Poly1305, X25519, Noise, WireGuard transport |
| `src/Tun` | wintun P/Invoke, session, MTU |
| `src/Tcp` | wire format, terminator state machine, offline self test |
| `src/Net` | IPv4/IPv6, routing, dialers, SOCKS5/HTTP/VLESS, kill switch, UDP relay |
| `src/Dns` | DNS wire format, DoH resolver |
| `src/Engine` | profile, scope, telemetry, lifecycle |
| `src/Host` | loopback JSON control host |
| `test/` | acceptance, leak, kill switch, IPv6, egress matrices, Python peers |
| `docs/images` | diagrams and terminal captures used by the README |
