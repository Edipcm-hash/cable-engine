# Stops WarpCord/NestOfNET so Cable Engine can own the routes during tests.
# Usage: .\takeover.ps1 -Stop | -Restore
param([switch]$Stop, [switch]$Restore)

$tasks = @('DiscordOnlyTunnel','WarpCordFrag','WarpCordHeal','NestOfNETHost','NestOfNETGuard')
$procs = @('sing-box','NestOfNET.Engine','warp-frag')

if ($Stop) {
    foreach ($name in $tasks) {
        $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if ($task -and $task.State -eq 'Running') { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }
        if ($task) { Disable-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue | Out-Null }
    }
    foreach ($name in $procs) {
        Get-Process -Name $name -ErrorAction SilentlyContinue | ForEach-Object {
            try { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
    Start-Sleep -Seconds 2
    $tuns = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'Nest|Warp|sing|Cable' }
    Write-Host ("kalan adaptör: " + (($tuns | ForEach-Object { $_.Name }) -join ', '))
    exit 0
}

if ($Restore) {
    foreach ($name in $tasks) {
        $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if ($task) { Enable-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue | Out-Null }
    }
    foreach ($name in @('DiscordOnlyTunnel','NestOfNETHost')) {
        $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if ($task) { Start-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }
    }
    Write-Host 'görevler yeniden etkin'
    exit 0
}

Write-Host 'kullanım: takeover.ps1 -Stop | -Restore'
exit 2
