<#
.SYNOPSIS
Installs the pinned Inno Setup 7 compiler and prints the path of its ISCC.exe.

.DESCRIPTION
The release workflow compiles the Windows installers (packaging/windows/TheWatcher.iss)
with Inno Setup 7. The Windows runner image only ships Inno Setup 6, and an
unpinned download (a package manager's "latest") could change what ships between
two runs, so this installs one version, checks it, and runs it. See
docs/adr/0006-build-the-windows-installers-with-inno-setup-7.md.

Before anything is run the download must match the pinned SHA-256 and carry a valid
Authenticode signature from the vendor's publisher. To move to another version,
change $Version and $Sha256 together: the hash is the asset's "digest" on the
release page (https://github.com/jrsoftware/issrc/releases), and
`gh release verify-asset is-<version with underscores> <file> --repo jrsoftware/issrc`
confirms that the file is the release's.

.PARAMETER Destination
Directory to install into. It is created if needed.

.PARAMETER CurrentUser
Install for the current user only, so no administrator rights are needed (for a
developer machine). The release workflow runs as an administrator and omits it.

.OUTPUTS
The full path of ISCC.exe, as the only output.

.EXAMPLE
$iscc = & scripts/release/install-inno-setup.ps1 -Destination "$env:RUNNER_TEMP\InnoSetup"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Destination,
    [switch]$CurrentUser
)

$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 does not offer TLS 1.2 by default on older systems.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

# Bump both together (see above).
$Version = '7.1.1'
$Sha256 = '8A5A6711C3766A6E5FB74F280BA0E3551E719CE94538D901FDBD1F8F9920B3F0'
$Publisher = 'Pyrsys B.V.'

# The x64 edition: the runners and the installers' target are x64.
$url = "https://github.com/jrsoftware/issrc/releases/download/is-$($Version -replace '\.', '_')/innosetup-$Version-x64.exe"

$work = Join-Path ([IO.Path]::GetTempPath()) ('inno-setup-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $installer = Join-Path $work "innosetup-$Version-x64.exe"

    # GitHub's download CDN sometimes answers with an error that the next try gets past.
    $downloaded = $false
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            Invoke-WebRequest -Uri $url -OutFile $installer -UseBasicParsing
            $downloaded = $true
            break
        } catch {
            Write-Host "Download attempt $attempt of 5 failed: $($_.Exception.Message)"
            Start-Sleep -Seconds 2
        }
    }
    if (-not $downloaded) { throw "Could not download $url" }

    # Verify before running anything from the download.
    $actual = (Get-FileHash -Path $installer -Algorithm SHA256).Hash
    if ($actual -ne $Sha256) {
        throw "innosetup-$Version-x64.exe has SHA-256 $actual but $Sha256 is pinned; refusing to run it."
    }
    $signature = Get-AuthenticodeSignature -FilePath $installer
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notlike "CN=$Publisher,*") {
        throw "innosetup-$Version-x64.exe is not validly signed by ${Publisher}: $($signature.Status), $($signature.SignerCertificate.Subject)"
    }

    # /MERGETASKS=!associatefileextension: do not take over .iss files on this machine.
    $log = Join-Path $work 'setup.log'
    $arguments = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/NOICONS',
                   '/MERGETASKS=!associatefileextension', "/DIR=`"$Destination`"", "/LOG=`"$log`"")
    if ($CurrentUser) { $arguments += '/CURRENTUSER' }
    $process = Start-Process -FilePath $installer -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        if (Test-Path $log) { Get-Content $log | Select-Object -Last 40 | ForEach-Object { Write-Host $_ } }
        throw "The Inno Setup installer exited with code $($process.ExitCode)."
    }

    $iscc = Join-Path $Destination 'ISCC.exe'
    if (-not (Test-Path $iscc)) { throw "$iscc was not installed." }
    Write-Host "Installed Inno Setup $Version at $Destination"
    Write-Output $iscc
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
