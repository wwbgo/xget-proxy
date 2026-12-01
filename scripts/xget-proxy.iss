#ifndef AppVersion
  #error AppVersion must be provided by package-windows.ps1
#endif

[Setup]
AppId={{8371E2D5-079B-4425-A88C-E20159FBD6D7}
AppName=xget-proxy
AppVersion={#AppVersion}
AppPublisher=wwbgo
AppPublisherURL=https://github.com/wwbgo/xget-proxy
DefaultDirName={localappdata}\Programs\xget-proxy
DisableProgramGroupPage=yes
OutputBaseFilename=xget-proxy-{#AppVersion}-win-x64-setup
VersionInfoVersion={#AppVersion}
SetupIconFile=..\assets\xget-proxy.ico
UninstallDisplayIcon={app}\xget-proxy-gui.exe
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
Compression=lzma2
SolidCompression=yes
RestartApplications=no

[Files]
Source: "..\target\release\xget-proxy-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\xget-proxy.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\xget-proxy.example.toml"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\xget-proxy"; Filename: "{app}\xget-proxy-gui.exe"; WorkingDir: "{app}"
