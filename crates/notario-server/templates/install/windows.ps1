# Notario: install (or remove) the homelab root CA on Windows, and optionally the notario CLI.
# Run in an elevated PowerShell:
#
#   irm {{ v.http_base }}/install/windows.ps1 | iex                                       # trust the root CA
#   & ([scriptblock]::Create((irm {{ v.http_base }}/install/windows.ps1))) -Cli         # ... and install notario
#   & ([scriptblock]::Create((irm {{ v.http_base }}/install/windows.ps1))) -SshClient   # ... and trust SSH host certificates
#   & ([scriptblock]::Create((irm {{ v.http_base }}/install/windows.ps1))) -Uninstall   # add -Cli / -SshClient to remove those too
#
# Root CA:  {{ v.root_name }}
# SHA-1 thumbprint: {{ v.root_sha1 }}
# SSH host CA: {{ v.ssh_host_fp }}
param([switch]$Uninstall, [switch]$Cli, [switch]$SshClient)

$ErrorActionPreference = 'Stop'
$CaUrl = '{{ v.http_base }}'
$HttpsUrl = '{{ v.https_base }}'
$RootSha256 = '{{ v.root_sha256_plain }}'
$CliDir = Join-Path $env:ProgramFiles 'notario'
$SshHostFp = '{{ v.ssh_host_fp }}'
# The global known_hosts file of the OpenSSH client that ships with Windows.
$KnownHosts = Join-Path $env:ProgramData 'ssh\ssh_known_hosts'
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

# Add or remove $CliDir in the machine PATH, keeping %VAR% entries unexpanded.
function Set-CliPath([bool]$Add) {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
    try {
        $old = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $parts = @($old -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ne $CliDir) })
        if ($Add) { $parts += $CliDir }
        $new = $parts -join ';'
        if ($new -ne $old) { $key.SetValue('Path', $new, 'ExpandString') }
    }
    finally { $key.Close() }
    # Setting a machine variable broadcasts WM_SETTINGCHANGE, so new terminals see the PATH.
    [Environment]::SetEnvironmentVariable('NOTARIO_INSTALLER', '1', 'Machine')
    [Environment]::SetEnvironmentVariable('NOTARIO_INSTALLER', $null, 'Machine')
}

function Install-Cli([string]$Tmp) {
    $url = "$HttpsUrl/downloads/notario-windows-x86_64.exe"
    $exe = Join-Path $Tmp 'notario.exe'
    Write-Host "Downloading the notario CLI from $url"
    # HTTPS, checked against the machine store that now trusts the pinned root.
    $ProgressPreference = 'SilentlyContinue'
    try { Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $exe }
    catch { throw "Could not download ${url}: $($_.Exception.Message). Does this server offer a Windows build? See $CaUrl/install" }
    $fs = [IO.File]::OpenRead($exe)
    try { $magic = New-Object byte[] 2; [void]$fs.Read($magic, 0, 2) } finally { $fs.Close() }
    if ($magic[0] -ne 0x4D -or $magic[1] -ne 0x5A) { throw "$url is not a Windows executable. NOT installing." }
    New-Item -ItemType Directory -Force -Path $CliDir | Out-Null
    Copy-Item -Force $exe (Join-Path $CliDir 'notario.exe')
    Set-CliPath $true
    if (($env:Path -split ';') -notcontains $CliDir) { $env:Path = "$env:Path;$CliDir" }
    Write-Host "Installed $(Join-Path $CliDir 'notario.exe') ($(& (Join-Path $CliDir 'notario.exe') --version))" -ForegroundColor Green
    Write-Host "Next, in a new terminal as your own user:"
    Write-Host "  notario login --server $HttpsUrl --web --fingerprint $RootSha256"
}

function Remove-KnownHostsBlock {
    if (-not (Test-Path $KnownHosts)) { return }
    $keep = New-Object System.Collections.Generic.List[string]
    $skip = $false
    foreach ($l in [IO.File]::ReadAllLines($KnownHosts)) {
        if ($l -eq '# BEGIN notario') { $skip = $true; continue }
        if ($l -eq '# END notario') { $skip = $false; continue }
        if (-not $skip) { $keep.Add($l) }
    }
    [IO.File]::WriteAllLines($KnownHosts, $keep)
}

function Install-SshClient {
    if ($SshHostFp -like '*not set up*') { throw 'The server has no SSH host CA yet (notario-server ssh init).' }
    Write-Host 'Downloading the SSH host CA (known_hosts line)'
    $text = (Invoke-WebRequest -UseBasicParsing -Uri "$HttpsUrl/ssh/known_hosts").Content
    if ($text -is [byte[]]) { $text = [Text.Encoding]::UTF8.GetString($text) }
    $line = $text -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -like '@cert-authority *' } | Select-Object -First 1
    if (-not $line) { throw 'The server sent no @cert-authority line.' }
    $f = $line -split '\s+'
    $sha = [Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String($f[3]))
    $fp = 'SHA256:' + [Convert]::ToBase64String($sha).TrimEnd('=')
    # Base64 is case-sensitive: -cne, not -ne.
    if ($fp -cne $SshHostFp) { throw "SSH host CA fingerprint mismatch: got $fp, expected $SshHostFp. NOT installing." }
    New-Item -ItemType Directory -Force -Path (Split-Path $KnownHosts) | Out-Null
    Remove-KnownHostsBlock
    $old = if (Test-Path $KnownHosts) { [IO.File]::ReadAllText($KnownHosts) } else { '' }
    if ($old -and -not $old.EndsWith("`n")) { $old += "`n" }
    [IO.File]::WriteAllText($KnownHosts, $old + "# BEGIN notario`n$line`n# END notario`n")
    Write-Host "ssh trusts host certificates from notario for: $($f[1])" -ForegroundColor Green
}

if ($Uninstall) {
    if ($SshClient) { Remove-KnownHostsBlock; Write-Host "Removed the notario block from $KnownHosts" }
    if ($Cli) {
        if (Test-Path $CliDir) { Remove-Item -Recurse -Force $CliDir; Write-Host "Removed $CliDir (each user's %APPDATA%\notario is kept)" }
        Set-CliPath $false
    }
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
    if ($Cli) { Install-Cli $tmp }
    if ($SshClient) { Install-SshClient }
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
