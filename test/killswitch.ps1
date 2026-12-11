# Fail-closed proof. While the tunnel runs, the scoped program is blocked on the physical NIC
# and reaches the internet only through the TUN. After a hard kill the firewall rules stay, so
# the program cannot fall back to the real line. Everything is cleaned up at the end.
#   powershell -File test\killswitch.ps1 -Wintun "C:\path\to\wintun.dll"
param(
    [int]$Port = 9113,
    [string]$Wintun = "",
    [string]$Program = 'curl.exe'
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

function Remove-CableAdapter {
    $adapter = Get-NetAdapter -Name Cable -ErrorAction SilentlyContinue
    if ($adapter -and (Get-Command Remove-NetAdapter -ErrorAction SilentlyContinue)) {
        $adapter | Remove-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue
    }
}

function Cleanup {
    Get-NetFirewallRule -DisplayName 'Cable-Block-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    Remove-CableAdapter
    Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') -and $_.InterfaceAlias -eq 'Cable' } |
        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in @('::/1', '8000::/1') -and $_.InterfaceAlias -eq 'Cable' } |
        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
}

Cleanup
Write-Host "kill switch matrisi (port $Port, program $Program)"
$arguments = @('--host', '--port', $Port, '--scope', $Program, '--fail-closed')
if ($Wintun) { $arguments += @('--wintun', $Wintun) }
$hostProc = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3

try {
    $connect = Api 'POST' '/v1/command' '{"action":"connect","mode":"auto"}' | ConvertFrom-Json
    Check 'K1 bağlantı' ($connect.ok -eq $true) "mod=$($connect.mode)"
    Start-Sleep -Seconds 3

    $rules = @(Get-NetFirewallRule -DisplayName 'Cable-Block-*' -ErrorAction SilentlyContinue)
    Check 'K2 kurallar kuruldu' ($rules.Count -gt 0) "kural=$($rules.Count)"

    $status = Api 'GET' '/v1/status' '' | ConvertFrom-Json
    Check 'K3 durum failClosed' ($status.failClosed -eq $true -and $status.blockedPrograms -gt 0) "program=$($status.blockedPrograms)"

    $scoped = & curl.exe -s -o NUL -w "%{http_code}" --max-time 15 https://discord.com/api/v9/gateway
    Check 'K4 kapsam içi tünelden çalışıyor' ($scoped -like '200*') $scoped

    # Hard kill: no shutdown path, no route cleanup, no rule removal.
    Stop-Process -Id $hostProc.Id -Force
    Start-Sleep -Seconds 3
    $afterKill = @(Get-NetFirewallRule -DisplayName 'Cable-Block-*' -ErrorAction SilentlyContinue)
    Check 'K5 çökme sonrası kurallar duruyor' ($afterKill.Count -gt 0) "kural=$($afterKill.Count)"

    # Remove whatever the dead engine left behind (adapter/routes) so only the firewall decides.
    Remove-CableAdapter
    Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') -and $_.InterfaceAlias -eq 'Cable' } |
        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1

    $blocked = & curl.exe -s -o NUL -w "%{http_code}" --max-time 8 https://api.ipify.org 2>&1
    Check 'K6 çökme sonrası program gerçek hatta çıkamıyor' (($blocked | Out-String).Trim() -ne '200') ($blocked | Out-String).Trim()

    Cleanup
    Start-Sleep -Seconds 1
    $restored = & curl.exe -s --max-time 10 https://api.ipify.org
    Check 'K7 temizlik sonrası program geri döndü' ($restored -match '^\d+\.\d+\.\d+\.\d+$') $restored
}
finally {
    try { Api 'POST' '/v1/command' '{"action":"shutdown"}' | Out-Null } catch { }
    if ($hostProc -and -not $hostProc.HasExited) { try { $hostProc.Kill() } catch { } }
    Cleanup
}

$passed = ($results | Where-Object { $_.Ok }).Count
$results | Format-Table -AutoSize
Write-Host ("sonuç: {0}/{1}" -f $passed, $results.Count)
if ($passed -ne $results.Count) { exit 7 }
exit 0
