; Optional Inno Setup script for CI/CD signed installers (Admin Mode)
#define MyAppName "NR Remote Desktop (Admin)"
#define MyAppVersion "0.1.0"
#define MyAppExeName "nr-client.exe"

[Setup]
AppId={{8D6B4F41-61E1-4B48-A687-7F063C1A1002}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
DefaultDirName={localappdata}\NR-Admin
DefaultGroupName=NR Remote Desktop
OutputDir=..\..\dist
OutputBaseFilename=NR-Admin-InnoSetup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=lowest

[Files]
Source: "..\..\target\release\nr-client.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\nr-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\nr-agent.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\NR Admin"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--mode admin"
Name: "{userdesktop}\NR Admin"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--mode admin"

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--mode admin"; Description: "Launch NR Admin"; Flags: nowait postinstall skipifsilent
