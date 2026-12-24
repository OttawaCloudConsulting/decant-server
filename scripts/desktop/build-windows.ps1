# SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
Build Decant.exe on Windows with Go. The console is checked in.

.DESCRIPTION
Usage: scripts\desktop\build-windows.ps1 [vMAJOR.MINOR.PATCH]

Give a tag to stamp that version into the app. Without one it is a development build.

Writes dist\Decant.exe, unsigned and without a checksum: signing changes the file, so sign it
before packaging it or recording a digest. The app draws its window with the WebView2 runtime,
which Windows 11 includes.
#>
param([string]$Tag = '')
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..\..')

$version = ''
if ($Tag) {
    # The same rule as scripts/image/version.sh.
    $number = '(0|[1-9][0-9]*)'
    $identifier = "($number|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    if ($Tag.Length -gt 129 -or $Tag -cnotmatch "^v$number[.]$number[.]$number(-$identifier([.]$identifier)*)?`$") {
        throw 'Expected vMAJOR.MINOR.PATCH with an optional prerelease and no build metadata.'
    }
    $version = $Tag.Substring(1)
}

function Invoke-Go {
    & go @args
    if ($LASTEXITCODE -ne 0) { throw "go $($args[0]) failed with exit code $LASTEXITCODE" }
}

$saved = @{}
foreach ($name in 'CGO_ENABLED', 'GOOS', 'GOARCH') { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
# The Go linker picks up any .syso file beside the package: here the icon, manifest and file details.
$resource = 'cmd\decant\rsrc_windows_amd64.syso'
try {
    # The resource tool runs on this computer, whatever the target is.
    $env:CGO_ENABLED = '0'; $env:GOOS = ''; $env:GOARCH = ''
    # File details hold dotted numbers. The prerelease label stays in the app only.
    $fileVersion = if ($version) { ($version -split '-')[0] + '.0' } else { '0.0.0.0' }
    Invoke-Go run github.com/tc-hib/go-winres@v0.3.3 make --in scripts/desktop/windows/winres.json `
        --out cmd/decant/rsrc --arch amd64 --file-version $fileVersion --product-version $fileVersion

    $env:GOOS = 'windows'; $env:GOARCH = 'amd64'
    $ldflags = '-s -w -H windowsgui'
    if ($version) { $ldflags += " -X main.releaseVersion=$version" }
    New-Item -ItemType Directory -Force dist | Out-Null
    Invoke-Go build -buildvcs=false -trimpath -tags 'desktop,production' -ldflags $ldflags -o dist/Decant.exe ./cmd/decant
}
finally {
    if (Test-Path $resource) { Remove-Item $resource }
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
}
$suffix = if ($version) { " for version $version" } else { '' }
Write-Output "Built dist\Decant.exe$suffix (unsigned)"
