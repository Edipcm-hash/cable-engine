# Leak checks for the IPv6 block. Needs an elevated shell and wintun.dll; it takes over the
# route table for the duration of the run and removes what it installed afterwards.
#   powershell -File test\leaks.ps1 -Wintun "C:\path\to\wintun.dll"
# The "v6 comes back" check only runs on a line that actually has IPv6.
param(
    [int]$Port = 9112,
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

$v6Capable = (Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Measure-Object).Count -gt 0
Write-Host "Cable Engine sızıntı matrisi (port $Port, hat v6: $v6Capable)"

$arguments = @('--host', '--port', $Port, '--scope', 'curl.exe', '--ipv6', 'block')
if ($Wintun) { $arguments += @('--wintun', $Wintun) }
$hostProc = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3

try {
    $connect = Api 'POST' '/v1/command' '{"action":"connect","mode":"auto"}' | ConvertFrom-Json
    Check 'L1 bağlantı' ($connect.ok -eq $true) "mod=$($connect.mode)"
    Start-Sleep -Seconds 2

    $adapter = Get-NetIPAddress -AddressFamily IPv6 -IPAddress 'fd00:cab1:e::1' -ErrorAction SilentlyContinue
    Check 'L2 v6 yakalama adresi' ($null -ne $adapter) "fd00:cab1:e::1"

    $v6Routes = Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in @('::/1', '8000::/1') }
    Check 'L3 v6 yakalama rotaları' ($v6Routes.Count -eq 2) "rota=$($v6Routes.Count)"

    # A literal address, so no DNS is involved: 2001:db8::1 is inside ::/1 and must hit the
    # tunnel. The engine answers with a RST, so curl fails at once instead of hanging.
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $v6 = & curl.exe -6 -s -o NUL -w "%{http_code}" --max-time 6 "http://[2001:db8::1]/" 2>&1
    $watch.Stop()
    $v6Text = ($v6 | Out-String).Trim()
    Check 'L4 v6 bağlantısı anında reddedildi' ($v6Text -ne '200' -and $watch.Elapsed.TotalSeconds -lt 5) ("$v6Text · $([int]$watch.Elapsed.TotalSeconds) sn")
    Check 'L5 v6 reddi curl tarafından görüldü' ($LASTEXITCODE -ne 0) "curl exit=$LASTEXITCODE"

    $status = Api 'GET' '/v1/status' '' | ConvertFrom-Json
    Check 'L6 v6 reddi sayılıyor' ($status.v6Rejected -gt 0) "v6Rejected=$($status.v6Rejected)"

    $scoped = & curl.exe -s -o NUL -w "%{http_code}" --max-time 15 https://discord.com/api/v9/gateway
    Check 'L7 v4 tünelden çalışıyor' ($scoped -like '200*') $scoped

    $myIp = & curl.exe -s --max-time 10 https://api.ipify.org
    Check 'L8 kapsam dışı gerçek IP' ($myIp -match '^\d+\.\d+\.\d+\.\d+$') $myIp

    Api 'POST' '/v1/command' '{"action":"disconnect"}' | Out-Null
    Start-Sleep -Seconds 2
    $leftover = Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in @('::/1', '8000::/1') }
    Check 'L9 kapanışta v6 rotası kalmadı' ($leftover.Count -eq 0) "kalan=$($leftover.Count)"

    if ($v6Capable) {
        $after = & curl.exe -6 -s -o NUL -w "%{http_code}" --max-time 8 https://ipv6.google.com 2>&1
        Check 'L10 kapanıştan sonra v6 geri geldi' (($after | Out-String).Trim() -eq '200') ($after | Out-String).Trim()
    }
    else {
        Check 'L10 v6 geri gelişi (hat v6 yok, atlandı)' $true 'bu hat IPv6 taşımıyor'
    }
}
finally {
    try { Api 'POST' '/v1/command' '{"action":"shutdown"}' | Out-Null } catch { }
    Start-Sleep -Seconds 2
    if ($hostProc -and -not $hostProc.HasExited) { try { $hostProc.Kill() } catch { } }
    Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in @('::/1', '8000::/1') } |
        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
}

$passed = ($results | Where-Object { $_.Ok }).Count
$results | Format-Table -AutoSize
Write-Host ("sonuç: {0}/{1}" -f $passed, $results.Count)
if ($passed -ne $results.Count) { exit 7 }
exit 0
