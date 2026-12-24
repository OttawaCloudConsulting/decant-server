# SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
Install, start and uninstall Decant Desktop from dist\Decant-Windows-x86_64-Setup.exe.

.DESCRIPTION
Usage: scripts\desktop\test-windows.ps1 [-Publisher name]

Installs into a temporary folder with temporary app data, for the current user. Run it from a
signed-in desktop, because WebView2 can refuse to open a window in a background session. It refuses to run
when Decant Desktop is already installed, because it would replace that copy.

-Publisher also requires a valid, timestamped signature by that publisher on the installer, the
app and the uninstaller.
#>
param([string]$Publisher = '')
$ErrorActionPreference = 'Stop'
$dist = (Resolve-Path (Join-Path $PSScriptRoot '..\..\dist')).Path
$setup = Join-Path $dist 'Decant-Windows-x86_64-Setup.exe'
$key = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{6B0F5C0E-2D3B-4C57-9E0B-7A1D5E0C9A42}_is1'
foreach ($hive in 'HKCU:', 'HKLM:') {
    if (Test-Path "$hive\$key") { throw 'Decant Desktop is already installed. Uninstall it before this test.' }
}
$shortcut = Join-Path ([Environment]::GetFolderPath('Programs')) 'Decant Desktop.lnk'

function Assert($condition, [string]$message) {
    if (-not $condition) { throw "FAILED: $message" }
    Write-Output "ok: $message"
}
function Assert-Signed([string]$path) {
    if (-not $Publisher) { return }
    $signature = Get-AuthenticodeSignature $path
    $name = Split-Path $path -Leaf
    Assert ($signature.Status -eq 'Valid') "$name has a valid signature ($($signature.Status))"
    $signer = $signature.SignerCertificate.GetNameInfo('SimpleName', $false)
    Assert ($signer -ceq $Publisher) "$name is signed by $signer"
    Assert ($null -ne $signature.TimeStamperCertificate) "$name has a timestamp"
}
function Invoke-Quiet([string]$program, [string[]]$arguments) {
    $process = Start-Process $program -ArgumentList $arguments -PassThru
    # Reading the handle now keeps the exit code available after the process ends.
    $null = $process.Handle
    if (-not $process.WaitForExit(60000)) { $process.Kill(); throw "$program did not finish in a minute" }
    $process.ExitCode
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ('decant-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$app = Join-Path $temp 'app'
$data = Join-Path $temp 'data'
New-Item -ItemType Directory $data | Out-Null
$savedData = $env:LOCALAPPDATA
$running = $null
try {
    Assert-Signed $setup
    $code = Invoke-Quiet $setup @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/CURRENTUSER', "/DIR=`"$app`"", "/LOG=`"$temp\install.log`"")
    Assert ($code -eq 0) "the installer exits with 0 ($code)"
    $exe = Join-Path $app 'Decant.exe'
    $uninstaller = Join-Path $app 'unins000.exe'
    Assert ((Get-FileHash $exe).Hash -eq (Get-FileHash (Join-Path $dist 'Decant.exe')).Hash) 'the installed app is dist\Decant.exe'
    Assert (Test-Path "HKCU:\$key") 'Windows lists the app as installed'
    Assert (Test-Path $shortcut) 'the Start menu has a shortcut'
    foreach ($file in 'LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES.md', 'LICENSES\Apache-2.0.txt', 'licences\go\LICENSE',
        'skills\decant\SKILL.md', 'skills\decant-vulnerabilities\SKILL.md') {
        Assert (Test-Path (Join-Path $app $file)) "$file is installed"
    }
    Assert-Signed $exe
    Assert-Signed $uninstaller

    # A port that nothing else uses, so that a running Decant does not matter.
    $listener = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, 0)
    $listener.Start(); $port = $listener.LocalEndpoint.Port; $listener.Stop()
    $env:LOCALAPPDATA = $data
    $running = Start-Process $exe -ArgumentList '-port', $port -PassThru
    $env:LOCALAPPDATA = $savedData
    $null = $running.Handle
    $status = 0
    for ($i = 0; $i -lt 60 -and $status -ne 200 -and -not $running.HasExited; $i++) {
        Start-Sleep -Milliseconds 500
        try { $status = [int](Invoke-WebRequest "http://127.0.0.1:$port/npm/is-number" -UseBasicParsing -TimeoutSec 20).StatusCode } catch { }
    }
    Assert ($status -eq 200) "the installed app answers a package request ($status)"

    $code = Invoke-Quiet $uninstaller @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')
    Assert ($code -ne 0 -and (Test-Path $exe)) "the uninstaller refuses while the app runs ($code)"
    Stop-Process -Id $running.Id -Force
    $running.WaitForExit()

    $code = Invoke-Quiet $uninstaller @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')
    Assert ($code -eq 0) "the uninstaller exits with 0 ($code)"
    # The uninstaller deletes itself from a copy, just after it exits.
    for ($i = 0; $i -lt 20 -and (Test-Path $app); $i++) { Start-Sleep -Milliseconds 500 }
    Assert (-not (Test-Path $app)) 'the app folder is gone'
    Assert (-not (Test-Path "HKCU:\$key")) 'Windows no longer lists the app'
    Assert (-not (Test-Path $shortcut)) 'the shortcut is gone'
    Assert (Test-Path (Join-Path $data 'Decant')) "the user's Decant data is kept"
}
finally {
    $env:LOCALAPPDATA = $savedData
    if ($running -and -not $running.HasExited) { Stop-Process -Id $running.Id -Force; $running.WaitForExit() }
    if (Test-Path (Join-Path $app 'unins000.exe')) { $null = Invoke-Quiet (Join-Path $app 'unins000.exe') @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') }
    # WebView2 helper processes release their files a moment after the app ends.
    for ($i = 0; $i -lt 20 -and (Test-Path $temp); $i++) {
        try { Remove-Item -Recurse -Force $temp } catch { Start-Sleep -Milliseconds 500 }
    }
}
