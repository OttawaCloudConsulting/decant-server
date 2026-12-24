; SPDX-License-Identifier: AGPL-3.0-or-later
; Compiled by scripts/desktop/package-windows.ps1, which passes Version, FileVersion, Root, Stage and Out.
#define Name "Decant Desktop"
#define Publisher "Ottawa Cloud Consulting Inc."
#define Site "https://github.com/OttawaCloudConsulting/decant-server"

[Setup]
; Windows and later installers find the installed copy by this ID. Never change it.
AppId={{6B0F5C0E-2D3B-4C57-9E0B-7A1D5E0C9A42}
AppName={#Name}
AppVersion={#Version}
AppPublisher={#Publisher}
AppPublisherURL={#Site}
AppSupportURL={#Site}
VersionInfoVersion={#FileVersion}
; Installs for the current user, so it needs no administrator.
PrivilegesRequired=lowest
DefaultDirName={autopf}\Decant
DisableDirPage=auto
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
SourceDir={#Root}
OutputDir={#Out}
OutputBaseFilename=Decant-Windows-x86_64-Setup
SetupIconFile={#Stage}\Decant.ico
UninstallDisplayIcon={app}\Decant.exe
LicenseFile=LICENSE
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
CloseApplications=yes
RestartApplications=no
#ifdef SignedUninstallerDir
; The compiler writes the uninstaller here and stops until that file carries a signature.
SignedUninstaller=yes
SignedUninstallerDir={#SignedUninstallerDir}
#endif

[Tasks]
Name: desktopicon; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[InstallDelete]
; An upgrade must not keep the licences of modules that it no longer contains.
Type: filesandordirs; Name: "{app}\licences"

[Files]
Source: "dist\Decant.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSES\*"; DestDir: "{app}\LICENSES"; Flags: ignoreversion
Source: "{#Stage}\licences\*"; DestDir: "{app}\licences"; Flags: ignoreversion recursesubdirs
Source: "cmd\decant\skills\*"; DestDir: "{app}\skills"; Flags: ignoreversion recursesubdirs

[Icons]
Name: "{autoprograms}\{#Name}"; Filename: "{app}\Decant.exe"
Name: "{autodesktop}\{#Name}"; Filename: "{app}\Decant.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Decant.exe"; Description: "{cm:LaunchProgram,{#Name}}"; Flags: nowait postinstall skipifsilent

[Code]
{ Windows does not let a running program be opened for writing, or deleted. }
function InitializeUninstall: Boolean;
var
  Exe: String;
begin
  Result := True;
  Exe := ExpandConstant('{app}\Decant.exe');
  if not FileExists(Exe) then
    Exit;
  try
    TFileStream.Create(Exe, fmOpenReadWrite).Free;
  except
    SuppressibleMsgBox('Close Decant Desktop, then uninstall it again.', mbError, MB_OK, IDOK);
    Result := False;
  end;
end;
