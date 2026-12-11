# Self-signed certificate for the VLESS/TLS test server, in PEM, with no external tools.
# .NET Framework has CertificateRequest but no PEM writer, so the two PEM files are assembled
# here: the certificate from raw DER, the key from an RSAPrivateKey DER built by hand.
param([string]$OutDir = (Join-Path $PSScriptRoot 'certs'), [string]$Subject = 'CN=vless.test')

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

function To-DerLength([int]$length) {
    if ($length -lt 128) { return ,([byte[]]@([byte]$length)) }
    $bytes = New-Object System.Collections.Generic.List[byte]
    $n = $length
    while ($n -gt 0) { $bytes.Insert(0, [byte]($n -band 0xFF)); $n = $n -shr 8 }
    $out = New-Object System.Collections.Generic.List[byte]
    $out.Add([byte](0x80 -bor $bytes.Count))
    $out.AddRange($bytes)
    return ,($out.ToArray())
}

function To-DerInteger([byte[]]$value) {
    $start = 0
    while ($start -lt ($value.Length - 1) -and $value[$start] -eq 0) { $start++ }
    $v = [byte[]]$value[$start..($value.Length - 1)]
    if (($v[0] -band 0x80) -ne 0) { $v = [byte[]](@([byte]0) + $v) }
    return ,([byte[]](@([byte]0x02) + (To-DerLength $v.Length) + $v))
}

function To-DerSequence([byte[]]$body) {
    return ,([byte[]](@([byte]0x30) + (To-DerLength $body.Length) + $body))
}

function To-Pem([string]$label, [byte[]]$der) {
    $base64 = [Convert]::ToBase64String($der)
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.AppendLine("-----BEGIN $label-----")
    for ($i = 0; $i -lt $base64.Length; $i += 64) {
        [void]$builder.AppendLine($base64.Substring($i, [Math]::Min(64, $base64.Length - $i)))
    }
    [void]$builder.AppendLine("-----END $label-----")
    return $builder.ToString()
}

$rsa = [System.Security.Cryptography.RSA]::Create(2048)
try {
    $request = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest(
        $Subject, $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $cert = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddYears(5))

    $certPath = Join-Path $OutDir 'vless.crt'
    $keyPath = Join-Path $OutDir 'vless.key'
    [IO.File]::WriteAllText($certPath, (To-Pem 'CERTIFICATE' $cert.RawData))

    $p = $rsa.ExportParameters($true)
    $body = New-Object System.Collections.Generic.List[byte]
    foreach ($field in @($p.Modulus, $p.Exponent, $p.D, $p.P, $p.Q, $p.DP, $p.DQ, $p.InverseQ)) {
        $body.AddRange([byte[]](To-DerInteger $field))
    }
    $version = [byte[]](0x02, 0x01, 0x00)
    $der = To-DerSequence ([byte[]]($version + $body.ToArray()))
    [IO.File]::WriteAllText($keyPath, (To-Pem 'RSA PRIVATE KEY' $der))

    Write-Host ("sertifika: {0}" -f $certPath)
    Write-Host ("anahtar  : {0}" -f $keyPath)
    $cert.Dispose()
}
finally {
    $rsa.Dispose()
}
