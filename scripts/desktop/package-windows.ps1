# SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
Package dist\Decant.exe, exactly as it is, into a Windows installer.

.DESCRIPTION
Usage: scripts\desktop\package-windows.ps1 [vMAJOR.MINOR.PATCH] [-SignedUninstaller]

Give the tag that build-windows.ps1 was given. Needs Go, Git for Windows and Inno Setup 6.3 or
later; set ISCC to the path of ISCC.exe if it is not in its usual folder.
-ReuseLicences takes dist\licences from an earlier run, and then needs only Inno Setup.

Writes dist\Decant-Windows-x86_64-Setup.exe, unsigned and without a checksum: sign it first.

-SignedUninstaller also puts a signed uninstaller in the installer. It takes two runs. The first
writes dist\uninstaller\uninst-*.e32 and no installer. Sign that file, then run this again.
#>
param([string]$Tag = '', [switch]$SignedUninstaller, [switch]$ReuseLicences)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location $root

$exe = Join-Path $root 'dist\Decant.exe'
if (-not (Test-Path $exe)) { throw 'Run scripts\desktop\build-windows.ps1 first.' }
# build-windows.ps1 checks the tag and stamps it, so the executable proves which tag is right.
$version = '0.0.0-dev'; $fileVersion = '0.0.0.0'
if ($Tag) {
    if ($Tag -cnotmatch '^v[0-9]+[.][0-9]+[.][0-9]+(-[0-9A-Za-z.-]+)?$') { throw 'Expected vMAJOR.MINOR.PATCH.' }
    $version = $Tag.Substring(1); $fileVersion = ($version -split '-')[0] + '.0'
}
$stamped = (Get-Item $exe).VersionInfo.FileVersion
if ($stamped -ne $fileVersion) { throw "dist\Decant.exe has file version $stamped, not $fileVersion." }

$iscc = $env:ISCC
if (-not $iscc) { $iscc = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe' }
if (-not (Test-Path $iscc)) { throw "Inno Setup 6 is not at $iscc. Install it, or set ISCC." }
$out = Join-Path $root 'dist'
$licences = Join-Path $out 'licences'
if (-not $ReuseLicences) {
    # Another bash.exe on the path can belong to WSL, which cannot run the Windows Go.
    $bash = Join-Path (& git --exec-path) '..\..\..\bin\bash.exe'
    if (-not (Test-Path $bash)) { throw 'Git for Windows is needed for its Bash.' }
    if (Test-Path $licences) { Remove-Item -Recurse -Force $licences }
    & $bash scripts/image/licences.sh ($licences.Replace('\', '/')) dist/Decant.exe
    if ($LASTEXITCODE -ne 0) { throw 'Collecting the licences failed.' }
}
$setup = Join-Path $out 'Decant-Windows-x86_64-Setup.exe'
if (Test-Path $setup) { Remove-Item $setup }
$stage = Join-Path ([IO.Path]::GetTempPath()) ('decant-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $stage | Out-Null
try {
    # An .ico file is a list of images. Windows reads PNG images in it.
    Add-Type -AssemblyName System.Drawing
    $source = [Drawing.Image]::FromFile((Join-Path $root 'cmd\decant\Decant.png'))
    $sizes = 16, 24, 32, 48, 64, 256
    $images = @(foreach ($size in $sizes) {
        $bitmap = New-Object Drawing.Bitmap $size, $size
        $graphics = [Drawing.Graphics]::FromImage($bitmap)
        $graphics.InterpolationMode = 'HighQualityBicubic'
        $graphics.DrawImage($source, 0, 0, $size, $size)
        $memory = New-Object IO.MemoryStream
        $bitmap.Save($memory, [Drawing.Imaging.ImageFormat]::Png)
        $graphics.Dispose(); $bitmap.Dispose()
        , $memory.ToArray()
    })
    $source.Dispose()
    $writer = New-Object IO.BinaryWriter ([IO.File]::Create((Join-Path $stage 'Decant.ico')))
    $writer.Write([uint16]0); $writer.Write([uint16]1); $writer.Write([uint16]$sizes.Count)
    $offset = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        # A size of 256 is written as 0.
        $side = [byte]($sizes[$i] % 256)
        $writer.Write($side); $writer.Write($side); $writer.Write([uint16]0)
        $writer.Write([uint16]1); $writer.Write([uint16]32)
        $writer.Write([uint32]$images[$i].Length); $writer.Write([uint32]$offset)
        $offset += $images[$i].Length
    }
    foreach ($image in $images) { $writer.Write([byte[]]$image) }
    $writer.Dispose()

    $options = @('/Qp', "/DVersion=$version", "/DFileVersion=$fileVersion", "/DRoot=$root", "/DStage=$stage", "/DOut=$out")
    if ($SignedUninstaller) {
        $signing = Join-Path $out 'uninstaller'
        New-Item -ItemType Directory -Force $signing | Out-Null
        $options += "/DSignedUninstallerDir=$signing"
    }
    $before = (Get-FileHash $exe).Hash
    & $iscc @options scripts\desktop\windows\Decant.iss
    $code = $LASTEXITCODE
    if ((Get-FileHash $exe).Hash -ne $before) { throw 'Packaging changed dist\Decant.exe.' }
    if ($code -ne 0) {
        if ($SignedUninstaller) {
            $unsigned = @(Get-ChildItem $signing -Filter 'uninst-*.e32' |
                Where-Object { (Get-AuthenticodeSignature $_.FullName).Status -eq 'NotSigned' })
            if ($unsigned.Count -eq 1) {
                Write-Output "Sign $($unsigned[0].FullName), then run this again."
                $global:LASTEXITCODE = 0
                return
            }
        }
        throw "Inno Setup failed with exit code $code."
    }
}
finally {
    Remove-Item -Recurse -Force $stage
}
Write-Output "Built dist\Decant-Windows-x86_64-Setup.exe for version $version (unsigned)"
