# Issue a TLS certificate from the homelab CA ({{ v.https_base }}).
# Usage: .\issue-cert.ps1 -Names wiki.lan,10.0.0.5 [-Days 365] [-CertProfile tls-server] [-Out .\certs] [-PfxPassword secret]
param(
    [Parameter(Mandatory = $true)][string[]]$Names,
    [int]$Days = 365,
    [string]$CertProfile = 'tls-server',
    [string]$KeyType = 'ecdsa-p256',
    [string]$Out = '.',
    [string]$PfxPassword
)
$ErrorActionPreference = 'Stop'
$Url = if ($env:NOTARIO_URL) { $env:NOTARIO_URL } else { '{{ v.https_base }}' }
if (-not $env:NOTARIO_TOKEN) { throw "Set `$env:NOTARIO_TOKEN to an API token from $Url/tokens" }
$headers = @{ Authorization = "Bearer $($env:NOTARIO_TOKEN)" }
$body = @{ profile = $CertProfile; common_name = $Names[0]; sans = $Names; days = $Days; key_type = $KeyType } | ConvertTo-Json
$r = Invoke-RestMethod -Method Post -Uri "$Url/api/v1/certificates" -Headers $headers -ContentType 'application/json' -Body $body
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$cn = $Names[0]
Set-Content -NoNewline -Path (Join-Path $Out "$cn.crt") -Value $r.certificate_pem
Set-Content -NoNewline -Path (Join-Path $Out "$cn.fullchain.crt") -Value $r.fullchain_pem
Set-Content -NoNewline -Path (Join-Path $Out "$cn.key") -Value $r.private_key
if ($PfxPassword) {
    $serial = $r.certificate.serial
    $pfxBody = @{ password = $PfxPassword; include_root = $true } | ConvertTo-Json
    Invoke-WebRequest -Method Post -Uri "$Url/api/v1/certificates/$serial/pfx" -Headers $headers -ContentType 'application/json' -Body $pfxBody -OutFile (Join-Path $Out "$cn.pfx") | Out-Null
}
Write-Host "Issued serial $($r.certificate.serial), valid until $($r.certificate.not_after). Files in $Out"
