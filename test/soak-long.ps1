# Long soak: keeps the tunnel busy for N minutes and writes a summary.
# Runs detached so it survives the shell that started it.
param([int]$Minutes = 10, [int]$Port = 9120, [string]$Log = '')

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'dist\cable.exe'
if (-not $Log) { $Log = Join-Path $PSScriptRoot 'soak-long.log' }

function Api([string]$method, [string]$path, [string]$body) {
    if ($method -eq 'GET') { return (Invoke-WebRequest -Uri "http://127.0.0.1:$Port$path" -UseBasicParsing -TimeoutSec 20).Content }
    return (Invoke-WebRequest -Uri "http://127.0.0.1:$Port$path" -Method POST -Body $body -ContentType 'application/json' -UseBasicParsing -TimeoutSec 90).Content
}

$hostProc = Start-Process -FilePath $exe -ArgumentList '--host', '--port', $Port, '--scope', 'curl.exe' -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3
$start = Get-Date
"soak başladı $($start.ToString('HH:mm:ss')) · $Minutes dk" | Out-File $Log -Encoding UTF8

try {
    $connect = Api 'POST' '/v1/command' '{"action":"connect","mode":"auto"}' | ConvertFrom-Json
    "mod: $($connect.mode)" | Out-File $Log -Append -Encoding UTF8
} catch {
    "connect hatası: $($_.Exception.Message)" | Out-File $Log -Append -Encoding UTF8
    exit 7
}

$ok = 0
$fail = 0
$latencies = New-Object System.Collections.Generic.List[double]
$end = (Get-Date).AddMinutes($Minutes)
$i = 0
while ((Get-Date) -lt $end) {
    $i++
    $out = & curl.exe -s -o NUL -w "%{http_code} %{time_total}" --max-time 12 https://discord.com/api/v9/gateway
    $parts = ($out -split ' ')
    $code = $parts[0]
    if ($code -eq '200') {
        $ok++
        if ($parts.Count -ge 2) { $latencies.Add([double]$parts[1]) }
    } else {
        $fail++
        "istek $i basarisiz: $out" | Out-File $Log -Append -Encoding UTF8
    }
    Start-Sleep -Seconds 4
}

try {
    $status = Api 'GET' '/v1/status' '' | ConvertFrom-Json
    $proc = Get-Process -Id $hostProc.Id
    $ram = [math]::Round($proc.WorkingSet64 / 1MB, 1)
} catch {
    $status = $null
    $ram = -1
}

$avg = if ($latencies.Count -gt 0) { [math]::Round(($latencies | Measure-Object -Average).Average * 1000, 0) } else { -1 }
$summary = "bitti $(Get-Date -Format HH:mm:ss) · ok=$ok fail=$fail · ort=$avg ms · RAM=$ram MB"
if ($status) {
    $summary += " · tcp=$($status.tcpTotal) packet=$($status.packetsIn)/$($status.packetsOut) latency=$($status.latencyMs)"
}
$summary | Out-File $Log -Append -Encoding UTF8

try { Api 'POST' '/v1/command' '{"action":"shutdown"}' | Out-Null } catch { }
Start-Sleep -Seconds 2
if (-not $hostProc.HasExited) { try { $hostProc.Kill() } catch { } }
Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') } |
    Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
