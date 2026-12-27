; Inno Setup 6 alternative to the MSI. Install one or the other, not both.
;   iscc /DAppVersion=1.0.0 /DBinDir=C:\path\to\bin aethermesh.iss

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef BinDir
  #define BinDir "..\..\build\windows"
#endif

[Setup]
AppId={{2F4C1E0D-8A53-4E8B-A0C9-5D3E6F1B7A92}
AppName=AetherMesh
AppVersion={#AppVersion}
AppPublisher=AetherMesh
DefaultDirName={autopf}\AetherMesh
; A fixed Program Files location keeps wintun.dll writable by administrators only.
DisableDirPage=yes
DefaultGroupName=AetherMesh
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputBaseFilename=aethermesh_{#AppVersion}_amd64_setup
UninstallDisplayIcon={app}\aethermesh-tray.exe
Compression=lzma2
SolidCompression=yes

[Files]
Source: "{#BinDir}\aethermeshd.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\aethermesh.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\aethermesh-tray.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
Name: "{commonappdata}\AetherMesh"; Flags: uninsneveruninstall

[Icons]
Name: "{group}\AetherMesh"; Filename: "{app}\aethermesh-tray.exe"
Name: "{group}\Uninstall AetherMesh"; Filename: "{uninstallexe}"

[Run]
; State and keys: SYSTEM and Administrators only.
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\AetherMesh"" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F"; Flags: runhidden
; "create" fails harmlessly on upgrade, and "config" then refreshes the existing service.
Filename: "{sys}\sc.exe"; Parameters: "create aethermeshd start= auto depend= Nsi/Tcpip DisplayName= ""AetherMesh Daemon"" binPath= ""\""{app}\aethermeshd.exe\"" --config \""{commonappdata}\AetherMesh\config.yaml\"""""; Flags: runhidden
Filename: "{sys}\sc.exe"; Parameters: "config aethermeshd start= auto binPath= ""\""{app}\aethermeshd.exe\"" --config \""{commonappdata}\AetherMesh\config.yaml\"""""; Flags: runhidden
Filename: "{sys}\sc.exe"; Parameters: "failure aethermeshd reset= 86400 actions= restart/5000/restart/5000/restart/5000"; Flags: runhidden
; Also restart when the daemon exits with an error, not only when it crashes.
Filename: "{sys}\sc.exe"; Parameters: "failureflag aethermeshd 1"; Flags: runhidden
Filename: "{sys}\sc.exe"; Parameters: "start aethermeshd"; Flags: runhidden
Filename: "{app}\aethermesh-tray.exe"; Description: "Start the AetherMesh tray icon"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM aethermesh-tray.exe"; Flags: runhidden; RunOnceId: "StopTray"
; "net stop" waits for the service to exit; "sc stop" returns immediately.
Filename: "{sys}\net.exe"; Parameters: "stop aethermeshd"; Flags: runhidden; RunOnceId: "StopService"
Filename: "{sys}\sc.exe"; Parameters: "delete aethermeshd"; Flags: runhidden; RunOnceId: "DeleteService"
; Remove the split-DNS (NRPT) rule in case the daemon could not. The ID is netif.NRPTRuleID;
; "{{" is how Inno writes a literal brace.
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -NonInteractive -Command ""Remove-Item -Recurse -Force -ErrorAction SilentlyContinue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{{6B1C1F0E-7A3D-4C52-9E64-AE7E4E5D0064}', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig\{{6B1C1F0E-7A3D-4C52-9E64-AE7E4E5D0064}'; Clear-DnsClientCache"""; Flags: runhidden; RunOnceId: "CleanNrpt"

[Code]
// Stop a previous install first so its files are not locked during an upgrade.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\net.exe'), 'stop aethermeshd', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM aethermesh-tray.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;
