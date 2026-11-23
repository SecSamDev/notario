# Notario: install (or remove) the homelab root CA on Windows. Run in an elevated PowerShell:
#
#   irm {{ v.http_base }}/install/windows.ps1 | iex
#   & ([scriptblock]::Create((irm {{ v.http_base }}/install/windows.ps1))) -Uninstall
#
# Root CA:  {{ v.root_name }}
# SHA-1 thumbprint: {{ v.root_sha1 }}
param([switch]$Uninstall)

$ErrorActionPreference = 'Stop'
$CaUrl = '{{ v.http_base }}'
$RootThumbprint = '{{ v.root_sha1 }}'
$IntermediateThumbprint = '{{ v.intermediate_sha1 }}'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated PowerShell (Run as Administrator).'
}

function Remove-ByThumbprint([string]$Store, [string]$Thumbprint) {
    Get-ChildItem "Cert:\LocalMachine\$Store" | Where-Object { $_.Thumbprint -eq $Thumbprint } | ForEach-Object {
        Write-Host "Removing $($_.Subject) from LocalMachine\$Store"
        Remove-Item -Path $_.PSPath
    }
}

if ($Uninstall) {
    Remove-ByThumbprint 'Root' $RootThumbprint
    Remove-ByThumbprint 'CA' $IntermediateThumbprint
    Write-Host 'Done: the homelab root CA is no longer trusted.' -ForegroundColor Green
    return
}

function Get-VerifiedCert([string]$Url, [string]$Expected, [string]$File) {
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $File
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $File
    if ($cert.Thumbprint -ne $Expected) {
        throw "Thumbprint mismatch for ${Url}: got $($cert.Thumbprint), expected $Expected. NOT installing."
    }
    return $cert
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('notario-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Write-Host "Downloading root CA from $CaUrl"
    $root = Get-VerifiedCert "$CaUrl/ca/root.der" $RootThumbprint (Join-Path $tmp 'root.cer')
    Import-Certificate -FilePath (Join-Path $tmp 'root.cer') -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    Write-Host "Trusted root: $($root.Subject)" -ForegroundColor Green

    $int = Get-VerifiedCert "$CaUrl/ca/intermediate.der" $IntermediateThumbprint (Join-Path $tmp 'intermediate.cer')
    Import-Certificate -FilePath (Join-Path $tmp 'intermediate.cer') -CertStoreLocation Cert:\LocalMachine\CA | Out-Null
    Write-Host "Intermediate: $($int.Subject)"

    # Firefox: use the Windows certificate store.
    $ff = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\Certificates'
    New-Item -Path $ff -Force | Out-Null
    New-ItemProperty -Path $ff -Name 'ImportEnterpriseRoots' -Value 1 -PropertyType DWord -Force | Out-Null
    Write-Host 'Firefox policy ImportEnterpriseRoots enabled'
    Write-Host 'Done. Restart open browsers.' -ForegroundColor Green
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
