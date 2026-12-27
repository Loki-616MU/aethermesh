<#
.SYNOPSIS
  Downloads the official Wintun release, verifies it, and extracts wintun.dll.
.EXAMPLE
  .\fetch-wintun.ps1 -Arch amd64 -OutDir ..\..\build\windows
#>
[CmdletBinding()]
param(
    [ValidateSet('amd64', 'arm64')]
    [string]$Arch = 'amd64',
    [string]$OutDir = (Join-Path $PSScriptRoot 'wintun')
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest

# Pinned: bump the version and hash together, using the value published on https://www.wintun.net/.
$Version = '0.14.1'
$ZipSha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'

$work = Join-Path ([IO.Path]::GetTempPath()) ("wintun-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $zip = Join-Path $work 'wintun.zip'
    Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-$Version.zip" -OutFile $zip -UseBasicParsing

    $actual = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $ZipSha256) {
        throw "Wintun SHA256 mismatch: expected $ZipSha256, got $actual"
    }

    Expand-Archive -Path $zip -DestinationPath $work
    $dll = Join-Path $work "wintun\bin\$Arch\wintun.dll"

    # Authenticode can only be checked on Windows; elsewhere the pinned SHA256 is the guarantee.
    if ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows) {
        $signature = Get-AuthenticodeSignature -FilePath $dll
        if ($signature.Status -ne 'Valid') {
            throw "wintun.dll signature is $($signature.Status)"
        }
    }

    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    Copy-Item $dll (Join-Path $OutDir 'wintun.dll') -Force
    Copy-Item (Join-Path $work 'wintun\LICENSE.txt') (Join-Path $OutDir 'wintun-LICENSE.txt') -Force
    Write-Host "wintun.dll $Version ($Arch) verified and copied to $OutDir"
}
finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
