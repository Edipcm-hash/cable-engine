# IPv6 tunnel mode: packets are captured and handed to the TCP terminator instead of being
# refused. On a line without IPv6 the egress cannot complete, so the proof is: the packet
# reaches the stack (v6Tunneled), no rejection is counted, and the app fails through the
# engine's own RST rather than a silent leak.
#   powershell -File test\ipv6.ps1 -Wintun "C:\path\to\wintun.dll"
param(
    [int]$Port = 9114,
    [string]$Wintun = ""
)

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'dist\cable.exe'
$results = New-Object System.Collections.Generic.List[object]

function Check([string]$name, [bool]$ok, [string]$detail) {
    $script:results.Add([pscustomobject]@{ Test = $name; Ok = $ok; Detail = $detail })
}
function Api([string]$method, [string]$path, [string]$body) {
    if ($method -eq 'GET') {
        return (Invoke-WebRequest -Uri "http://127.0.0.1:$Port$path" -UseBasicParsing -TimeoutSec 20).Content
    }
    return (Invoke-WebRequest -Uri "http://127.0.0.1:$Port$path" -Method POST -Body $body -ContentType 'application/json' -UseBasicParsing -TimeoutSec 90).Content
}
function Cleanup {
    Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in @('::/1', '8000::/1') } |
        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') } |
        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
}

Cleanup
Write-Host "IPv6 tünel matrisi (port $Port)"
$arguments = @('--host', '--port', $Port, '--scope', 'curl.exe', '--ipv6', 'tunnel')
if ($Wintun) { $arguments += @('--wintun', $Wintun) }
$hostProc = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3

try {
    $connect = Api 'POST' '/v1/command' '{"action":"connect","mode":"auto"}' | ConvertFrom-Json
    Check 'V1 bağlantı' ($connect.ok -eq $true) "mod=$($connect.mode)"
    Start-Sleep -Seconds 2

    $routes = Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in @('::/1', '8000::/1') }
    Check 'V2 yakalama rotaları' ($routes.Count -eq 2) "rota=$($routes.Count)"

    $watch = [Diagnostics.Stopwatch]::StartNew()
    $v6 = & curl.exe -6 -s -o NUL -w "%{http_code}" --max-time 8 "http://[2001:db8::1]/" 2>&1
    $watch.Stop()

    $status = Api 'GET' '/v1/status' '' | ConvertFrom-Json
    Check 'V3 v6 paketi yığına geldi' ($status.v6Tunneled -gt 0) "v6Tunneled=$($status.v6Tunneled)"
    Check 'V4 v6 reddedilmedi' ($status.v6Rejected -eq 0) "v6Rejected=$($status.v6Rejected)"
    Check 'V5 uygulama hızlı başarısız oldu' ($watch.Elapsed.TotalSeconds -lt 6) "$([int]$watch.Elapsed.TotalSeconds) sn · $((($v6 | Out-String).Trim()))"

    $scoped = & curl.exe -s -o NUL -w "%{http_code}" --max-time 15 https://discord.com/api/v9/gateway
    Check 'V6 v4 tüneli bozulmadı' ($scoped -like '200*') $scoped

    Api 'POST' '/v1/command' '{"action":"disconnect"}' | Out-Null
    Start-Sleep -Seconds 2
    $left = Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in @('::/1', '8000::/1') }
    Check 'V7 kapanışta rota kalmadı' ($left.Count -eq 0) "kalan=$($left.Count)"
}
finally {
    try { Api 'POST' '/v1/command' '{"action":"shutdown"}' | Out-Null } catch { }
    Start-Sleep -Seconds 2
    if ($hostProc -and -not $hostProc.HasExited) { try { $hostProc.Kill() } catch { } }
    Cleanup
}

$passed = ($results | Where-Object { $_.Ok }).Count
$results | Format-Table -AutoSize
Write-Host ("sonuç: {0}/{1}" -f $passed, $results.Count)
if ($passed -ne $results.Count) { exit 7 }
exit 0
