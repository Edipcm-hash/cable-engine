$ErrorActionPreference = 'Continue'
Set-Location 'C:\Users\Administrator\Desktop\WarpCord\cable-engine'
$log = 'C:\Users\Administrator\Desktop\WarpCord\cable-engine\test\soak.log'
"--- soak $(Get-Date -Format HH:mm:ss) ---" | Out-File $log -Encoding UTF8
$ok = 0; $fail = 0
$codes = @()
for ($i = 0; $i -lt 40; $i++) {
  $code = & curl.exe -s -o NUL -w "%{http_code}" --max-time 10 https://discord.com/api/v9/gateway
  if ($code -eq '200') { $ok++ } else { $fail++ }
  $codes += $code
  Start-Sleep -Seconds 2
}
$summary = "ok=$ok fail=$fail codes=$($codes -join ',')"
$summary | Out-File $log -Append -Encoding UTF8
$summary
