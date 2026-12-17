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
CloseApplications=no
RestartApplications=no

[Files]
Source: "..\target\release\xget-proxy-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\xget-proxy.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\xget-proxy.example.toml"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\xget-proxy"; Filename: "{app}\xget-proxy-gui.exe"; WorkingDir: "{app}"

[Code]
const
  EVENT_MODIFY_STATE = $0002;

function OpenEventW(dwDesiredAccess: DWORD; bInheritHandle: BOOL; lpName: String): THandle;
  external 'OpenEventW@kernel32.dll stdcall';
function SetEvent(hEvent: THandle): BOOL;
  external 'SetEvent@kernel32.dll stdcall';
function CloseHandle(hObject: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';

function IsProcessRunning(const ImageName: String): Boolean;
var
  Cmd, Params: String;
  ResultCode: Integer;
begin
  Result := False;
  Cmd := ExpandConstant('{sys}\cmd.exe');
  Params := '/C ""' + ExpandConstant('{sys}\tasklist.exe') +
    '" /NH /FO CSV /FI "IMAGENAME eq ' + ImageName + '" | "' +
    ExpandConstant('{sys}\find.exe') + '" /I "' + ImageName + '" >nul"';
  if Exec(Cmd, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := (ResultCode = 0);
end;

function IsAnyTargetRunning(): Boolean;
begin
  Result := IsProcessRunning('xget-proxy-gui.exe') or IsProcessRunning('xget-proxy.exe');
end;

function WaitForProcessExit(const ImageName: String; MaxWaitMs: Integer): Boolean;
var
  Elapsed: Integer;
begin
  Elapsed := 0;
  while IsProcessRunning(ImageName) do
  begin
    if Elapsed >= MaxWaitMs then
    begin
      Result := False;
      Exit;
    end;
    Sleep(100);
    Elapsed := Elapsed + 100;
  end;
  Result := True;
end;

function WaitUntilAllStopped(MaxWaitMs: Integer): Boolean;
var
  Elapsed: Integer;
begin
  Elapsed := 0;
  while IsAnyTargetRunning() do
  begin
    if Elapsed >= MaxWaitMs then
    begin
      Result := False;
      Exit;
    end;
    Sleep(100);
    Elapsed := Elapsed + 100;
  end;
  Result := True;
end;

function IsFileLocked(const FileName: String): Boolean;
var
  Stream: TFileStream;
begin
  Result := False;
  if not FileExists(FileName) then
    Exit;
  try
    Stream := TFileStream.Create(FileName, fmOpenReadWrite or fmShareExclusive);
    Stream.Free;
  except
    Result := True;
  end;
end;

function WaitForFilesUnlocked(const AppDir: String; MaxWaitMs: Integer): Boolean;
var
  GuiExe, CliExe: String;
  Elapsed: Integer;
begin
  GuiExe := AddBackslash(AppDir) + 'xget-proxy-gui.exe';
  CliExe := AddBackslash(AppDir) + 'xget-proxy.exe';
  Elapsed := 0;
  while IsFileLocked(GuiExe) or IsFileLocked(CliExe) do
  begin
    if Elapsed >= MaxWaitMs then
    begin
      Result := False;
      Exit;
    end;
    Sleep(100);
    Elapsed := Elapsed + 100;
  end;
  Result := True;
end;

function SignalGracefulShutdown(): Boolean;
var
  Handle: THandle;
begin
  Result := False;
  Handle := OpenEventW(EVENT_MODIFY_STATE, False, 'Local\xget-proxy-gui-shutdown');
  if Handle <> 0 then
  begin
    Result := SetEvent(Handle);
    CloseHandle(Handle);
  end;
end;

function StopRunningInstances(const AppDir: String; var ErrorMsg: String): Boolean;
var
  TaskkillPath, KillParams: String;
  ResultCode: Integer;
begin
  ErrorMsg := '';
  if (not IsAnyTargetRunning()) and WaitForFilesUnlocked(AppDir, 0) then
  begin
    Result := True;
    Exit;
  end;

  // 1. Ask modern xget-proxy-gui.exe to exit cleanly (restores PAC/hosts/tray without UAC).
  if IsProcessRunning('xget-proxy-gui.exe') and SignalGracefulShutdown() then
    WaitForProcessExit('xget-proxy-gui.exe', 5000);

  TaskkillPath := ExpandConstant('{sys}\taskkill.exe');
  KillParams := '/F /T /IM xget-proxy-gui.exe /IM xget-proxy.exe';

  // 2. Force-terminate any remaining instances at current privilege level.
  if IsAnyTargetRunning() then
  begin
    if Exec(TaskkillPath, KillParams, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0) then
      WaitUntilAllStopped(3000)
    else
      WaitUntilAllStopped(500);
  end;

  // 3. If an elevated instance (e.g. older Administrator xget-proxy-gui.exe) is still running,
  //    elevate taskkill via UAC so the upgrade/uninstall can finish instead of failing.
  if IsAnyTargetRunning() then
  begin
    ShellExec('runas', TaskkillPath, KillParams, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    WaitUntilAllStopped(5000);
  end;

  if IsAnyTargetRunning() then
  begin
    ErrorMsg := 'Unable to automatically stop the running xget-proxy process. Please close it manually and retry.';
    Result := False;
    Exit;
  end;

  if not WaitForFilesUnlocked(AppDir, 5000) then
  begin
    ErrorMsg := 'xget-proxy executable files are still in use. Please close any running instances and retry.';
    Result := False;
    Exit;
  end;

  Result := True;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ErrorMsg: String;
begin
  Result := '';
  if not StopRunningInstances(ExpandConstant('{app}'), ErrorMsg) then
    Result := ErrorMsg;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ErrorMsg: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    if (not StopRunningInstances(ExpandConstant('{app}'), ErrorMsg)) and (not UninstallSilent) then
      MsgBox(ErrorMsg, mbError, MB_OK);
  end;
end;
