; Inno Setup script for the NetInventory Windows agent.
; Build:  iscc /DAppVersion=1.0.0 installer.iss   -> Output\NetInventoryAgent-Setup.exe
; Silent: NetInventoryAgent-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /SERVER="http://192.168.1.10:8080" /TOKEN="xxxx"

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

[Setup]
AppId={{6B1E2C4A-7D0F-4C55-9A61-3E2B8F1D9C70}
AppName=NetInventory Agent
AppVersion={#AppVersion}
AppPublisher=NetInventory
DefaultDirName={autopf}\NetInventory
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x86compatible x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=Output
OutputBaseFilename=NetInventoryAgent-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName=NetInventory Agent
MinVersion=6.1sp1

[Files]
Source: "NetInventoryAgent.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "install.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "uninstall.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Run]
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\install.ps1"" -NoCopy -SourceDir ""{app}"" -Server ""{code:GetServer}"" -Token ""{code:GetToken}"""; \
  StatusMsg: "กำลังตั้งค่าและส่งข้อมูลครั้งแรก..."; Flags: runhidden waituntilterminated

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\uninstall.ps1"" -KeepFiles"; \
  Flags: runhidden waituntilterminated; RunOnceId: "RemoveTask"

[Code]
var
  ServerPage: TInputQueryWizardPage;

function ParamOrEmpty(const Name: String): String;
begin
  Result := Trim(ExpandConstant('{param:' + Name + '|}'));
end;

procedure InitializeWizard;
begin
  ServerPage := CreateInputQueryPage(wpWelcome,
    'ตั้งค่าการเชื่อมต่อ', 'ระบุที่อยู่ของ NetInventory server',
    'ดู Server URL และ Agent Token ได้ที่หน้าเว็บ dashboard แท็บ "ติดตั้ง Agent"');
  ServerPage.Add('Server URL (เช่น http://192.168.1.10:8080):', False);
  ServerPage.Add('Agent Token:', False);
  ServerPage.Values[0] := ParamOrEmpty('SERVER');
  ServerPage.Values[1] := ParamOrEmpty('TOKEN');
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = ServerPage.ID then
  begin
    if (Pos('http', LowerCase(Trim(ServerPage.Values[0]))) <> 1) or (Trim(ServerPage.Values[1]) = '') then
    begin
      MsgBox('กรุณากรอก Server URL (ขึ้นต้นด้วย http:// หรือ https://) และ Agent Token', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function InitializeSetup: Boolean;
begin
  Result := True;
  if WizardSilent and ((ParamOrEmpty('SERVER') = '') or (ParamOrEmpty('TOKEN') = '')) then
  begin
    Log('Silent install requires /SERVER= and /TOKEN=');
    Result := False;
  end;
end;

function GetServer(Param: String): String;
begin
  Result := Trim(ServerPage.Values[0]);
end;

function GetToken(Param: String): String;
begin
  Result := Trim(ServerPage.Values[1]);
end;
