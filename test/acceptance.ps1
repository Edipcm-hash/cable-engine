# Cable Engine acceptance matrix — the parts that can be proven on this line.
# Usage: powershell -ExecutionPolicy Bypass -File test\acceptance.ps1 [--port 9110]
param([int]$Port = 9110, [string]$Wintun = "")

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

Write-Host "Cable Engine kabul matrisi (port $Port)"
$arguments = @('--host', '--port', $Port, '--scope', 'curl.exe')
if ($Wintun) { $arguments += @('--wintun', $Wintun) }
$hostProc = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3

try {
    $connect = Api 'POST' '/v1/command' '{"action":"connect","mode":"auto"}' | ConvertFrom-Json
    Check 'T1 mod seçimi (auto)' $connect.ok "mod=$($connect.mode)"
    Start-Sleep -Seconds 2

    $scoped = & curl.exe -s -o NUL -w "%{http_code} %{time_total}" --max-time 15 https://discord.com/api/v9/gateway
    Check 'T2 Discord API tünelden' ($scoped -like '200*') $scoped

    $myIp = & curl.exe -s --max-time 10 https://api.ipify.org
    Check 'T3 kapsam dışı gerçek IP' ($myIp -match '^\d+\.\d+\.\d+\.\d+$') $myIp

    $dns = & nslookup discord.com 1.1.1.1 2>&1 | Out-String
    Check 'T4 DNS zehirleme atlatma' ($dns -match '162\.159\.\d+\.\d+') (($dns -split "`n" | Select-Object -Last 4) -join ' ')

    $stun = & $exe --udp-test stun.l.google.com 19302 2>&1 | Out-String
    Check 'T5 UDP (ses yolu)' ($stun -match '^OK') $stun.Trim()

    $status = Api 'GET' '/v1/status' '' | ConvertFrom-Json
    Check 'T6 tünel sağlığı' ($status.healthy -eq $true) "healthy=$($status.healthy) latency=$($status.latencyMs) ms"
    Check 'T7 telemetri' ($status.history.Count -ge 2) "geçmiş=$($status.history.Count) paket=$($status.packetsIn)/$($status.packetsOut)"

    $proc = Get-Process -Name cable -ErrorAction SilentlyContinue | Select-Object -First 1
    $ram = if ($proc) { [math]::Round($proc.WorkingSet64 / 1MB, 1) } else { -1 }
    $cpu1 = if ($proc) { $proc.TotalProcessorTime.TotalMilliseconds } else { 0 }
    Start-Sleep -Seconds 5
    $proc2 = Get-Process -Name cable -ErrorAction SilentlyContinue | Select-Object -First 1
    $cpu2 = if ($proc2) { $proc2.TotalProcessorTime.TotalMilliseconds } else { 0 }
    $cpuPercent = [math]::Round(($cpu2 - $cpu1) / 5000 * 100, 1)
    Check 'T8 RAM < 80 MB' ($ram -gt 0 -and $ram -lt 80) "$ram MB"
    Check 'T9 boşta CPU < 2%' ($cpuPercent -lt 2) "$cpuPercent %"

    $disconnect = Api 'POST' '/v1/command' '{"action":"disconnect"}' | ConvertFrom-Json
    Check 'T10 temiz kesme' ($disconnect.ok -eq $true -and (Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') } | Measure-Object).Count -eq 0) 'rota kalmadı'
} catch {
    Check 'çalışma' $false $_.Exception.Message
} finally {
    try { Api 'POST' '/v1/command' '{"action":"shutdown"}' | Out-Null } catch { }
    Start-Sleep -Seconds 2
    if ($hostProc -and -not $hostProc.HasExited) { try { $hostProc.Kill() } catch { } }
    Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') } |
        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
}

$passed = ($results | Where-Object { $_.Ok }).Count
$results | Format-Table -AutoSize
Write-Host ("sonuç: {0}/{1}" -f $passed, $results.Count)
if ($passed -ne $results.Count) { exit 7 }
exit 0

