; Optional Inno Setup script for CI/CD signed installers (User Mode)
#define MyAppName "NR Remote Desktop (User)"
#define MyAppVersion "0.1.0"
#define MyAppExeName "nr-client.exe"

[Setup]
AppId={{8D6B4F41-61E1-4B48-A687-7F063C1A1001}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
DefaultDirName={localappdata}\NR-User
DefaultGroupName=NR Remote Desktop
OutputDir=..\..\dist
OutputBaseFilename=NR-User-InnoSetup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=lowest

[Files]
Source: "..\..\target\release\nr-client.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\nr-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\nr-agent.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\NR User"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--mode user"
Name: "{userdesktop}\NR User"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--mode user"

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--mode user"; Description: "Launch NR User"; Flags: nowait postinstall skipifsilent
