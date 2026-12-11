# Outbound (egress) matrix: SOCKS5, HTTP CONNECT, VLESS over TCP and TLS, plus two negative
# cases that must fail. No admin, no TUN, no routes: the dialers are exercised through
# `cable.exe --egress-test`, so this runs on a plain CI runner.
param(
    [int]$EchoPort = 9001,
    [int]$SocksPort = 1080,
    [int]$SocksAuthPort = 1081,
    [int]$HttpPort = 8080,
    [int]$HttpAuthPort = 8081,
    [int]$VlessPort = 8443,
    [int]$VlessPlainPort = 8444
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'dist\cable.exe'
$uuid = '11111111-2222-3333-4444-555555555555'
$certDir = Join-Path $PSScriptRoot 'certs'
$results = New-Object System.Collections.Generic.List[object]

if (-not (Test-Path $exe)) { throw "cable.exe yok: $exe" }
if (-not (Test-Path (Join-Path $certDir 'vless.crt'))) {
    & powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'make-cert.ps1') | Out-Null
}

$log = Join-Path $env:TEMP 'cable-egress-servers.log'
$logErr = Join-Path $env:TEMP 'cable-egress-servers.err'
Remove-Item $log, $logErr -ErrorAction SilentlyContinue

$serverArgs = @(
    (Join-Path $PSScriptRoot 'egress_servers.py'),
    '--echo', $EchoPort,
    '--socks', $SocksPort,
    '--socks-auth', $SocksAuthPort,
    '--http', $HttpPort,
    '--http-auth', $HttpAuthPort,
    '--vless', $VlessPort,
    '--vless-plain', $VlessPlainPort,
    '--socks-user', 'cable',
    '--socks-pass', 'engine',
    '--http-user', 'cable',
    '--http-pass', 'engine',
    '--uuid', $uuid,
    '--tls-cert', (Join-Path $certDir 'vless.crt'),
    '--tls-key', (Join-Path $certDir 'vless.key')
)
$server = Start-Process -FilePath 'python' -ArgumentList $serverArgs -PassThru -NoNewWindow `
    -RedirectStandardOutput $log -RedirectStandardError $logErr
Write-Host "egress sunucuları: PID $($server.Id)"

$ready = $false
for ($i = 0; $i -lt 100; $i++) {
    Start-Sleep -Milliseconds 200
    if ((Test-Path $log) -and ((Get-Content $log -Raw) -match 'READY')) { $ready = $true; break }
    if ($server.HasExited) { break }
}
if (-not $ready) {
    Write-Host "sunucular açılmadı:" -ForegroundColor Red
    Get-Content $logErr -ErrorAction SilentlyContinue | Select-Object -Last 20
    if (-not $server.HasExited) { $server.Kill() }
    exit 8
}

function Test-Egress([string]$name, [string]$uri, [string]$target, [bool]$expectOk, [string[]]$extra = @()) {
    $arguments = @('--egress-test', $uri, '--target', $target, '--count', '2', '--timeout', '6000') + $extra
    $output = & $exe @arguments 2>&1 | Out-String
    $ok = $LASTEXITCODE -eq 0
    $passed = ($ok -eq $expectOk)
    $matches = [regex]::Matches($output, '(\d+)/(\d+)')
    $detail = if ($matches.Count -gt 0) { $matches[$matches.Count - 1].Value } else { 'hata' }
    $results.Add([pscustomobject]@{ Test = $name; Ok = $passed; Detail = $detail })
    if (-not $passed) { Write-Host $output -ForegroundColor DarkGray }
}

try {
    Test-Egress 'socks5 (ip hedef)'        "socks5://127.0.0.1:$SocksPort"                 "127.0.0.1:$EchoPort" $true
    Test-Egress 'socks5 (alan adi)'       "socks5://127.0.0.1:$SocksPort"                 "localhost:$EchoPort" $true
    Test-Egress 'socks5 (kimlik dogrulama)' "socks5://cable:engine@127.0.0.1:$SocksAuthPort" "127.0.0.1:$EchoPort" $true
    Test-Egress 'http connect'             "http://127.0.0.1:$HttpPort"                     "127.0.0.1:$EchoPort" $true
    Test-Egress 'http connect (auth)'      "http://cable:engine@127.0.0.1:$HttpAuthPort"     "127.0.0.1:$EchoPort" $true
    Test-Egress 'vless tcp'                "vless://$uuid@127.0.0.1:${VlessPlainPort}?encryption=none&security=none&type=tcp" "localhost:$EchoPort" $true
    Test-Egress 'vless tls'                "vless://$uuid@127.0.0.1:${VlessPort}?encryption=none&security=tls&sni=vless.test&insecure=1&type=tcp" "localhost:$EchoPort" $true
    Test-Egress 'vless yanlis uuid (ret)'  "vless://21111111-2222-3333-4444-555555555555@127.0.0.1:${VlessPlainPort}?security=none" "localhost:$EchoPort" $false
    Test-Egress 'http yanlis sifre (ret)'  "http://cable:yanlis@127.0.0.1:$HttpAuthPort"    "127.0.0.1:$EchoPort" $false
    Test-Egress 'zincir: ilk olu, yedek calisiyor' "socks5://127.0.0.1:1099" "127.0.0.1:$EchoPort" $true @('--fallback', "socks5://127.0.0.1:$SocksPort")
    Test-Egress 'zincir: hepsi olu (ret)' "socks5://127.0.0.1:1099" "127.0.0.1:$EchoPort" $false

    $chainFile = Join-Path $env:TEMP 'cable-outbounds.txt'
    @('# test listesi', "olu | socks5://127.0.0.1:1099", "canli | socks5://127.0.0.1:$SocksPort") | Set-Content -Path $chainFile -Encoding ASCII
    Test-Egress 'dosyadan zincir' "direct://" "127.0.0.1:$EchoPort" $true @('--outbound-file', $chainFile)
}
finally {
    if (-not $server.HasExited) { $server.Kill() }
}

$passed = ($results | Where-Object { $_.Ok }).Count
$results | Format-Table -AutoSize
Write-Host ("sonuç: {0}/{1}" -f $passed, $results.Count)
if ($passed -ne $results.Count) { exit 7 }
exit 0
