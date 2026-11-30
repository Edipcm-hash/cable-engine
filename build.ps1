<#
.SYNOPSIS
    Builds Cable Engine: dist\cable.exe (developer/self-test CLI).
.DESCRIPTION
    Uses the C# compiler that ships with .NET Framework 4.x, like the rest of the repo:
    no .NET SDK, no NuGet, no MSBuild. Failures are loud.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File cable-engine\build.ps1 -Selftest
#>
[CmdletBinding()]
param(
    [switch]$Selftest,
    [switch]$Clean,
    [switch]$Bench
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$src = Join-Path $root 'src'
$dist = Join-Path $root 'dist'
$exe = Join-Path $dist 'cable.exe'

if ($Clean -and (Test-Path -LiteralPath $dist)) {
    Remove-Item -LiteralPath $dist -Recurse -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Path $dist -Force | Out-Null

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc)) { throw "C# derleyicisi bulunamadi: $csc" }
$framework = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'

$sources = Get-ChildItem -LiteralPath $src -Recurse -Filter '*.cs' | Sort-Object FullName | ForEach-Object { $_.FullName }
if ($sources.Count -eq 0) { throw "Kaynak yok: $src" }

$refs = @(
    (Join-Path $framework 'System.dll'),
    (Join-Path $framework 'System.Core.dll'),
    (Join-Path $framework 'System.Numerics.dll'),
    (Join-Path $framework 'System.Net.Http.dll')
) | ForEach-Object { "/r:$_" }

Write-Host ("Cable Engine derleniyor: {0} dosya" -f $sources.Count)
& $csc /nologo /noconfig /target:exe /platform:anycpu /optimize+ /warn:4 /codepage:65001 `
    "/out:$exe" @refs $sources
if ($LASTEXITCODE -ne 0) { throw "Derleme basarisiz (csc $LASTEXITCODE)" }
Write-Host ("Hazir: {0} ({1} KB)" -f $exe, [math]::Round((Get-Item -LiteralPath $exe).Length / 1KB))

if ($Selftest) {
    & $exe --selftest
    if ($LASTEXITCODE -ne 0) { throw "Selftest basarisiz" }
}

if ($Bench) {
    & $exe --bench --seconds 3
    if ($LASTEXITCODE -ne 0) { throw "Bench basarisiz" }
}

