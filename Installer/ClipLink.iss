[Setup]
AppId={{2B9A9C06-D1B2-4166-8821-68E7A23BDA7D}
AppName=ClipLink
AppVersion=0.6.0
DefaultDirName={localappdata}\Programs\ClipLink
DefaultGroupName=ClipLink
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
MinVersion=10.0.19045
OutputDir=..\out
#ifdef Lite
OutputBaseFilename=ClipLink-Lite-Update-win-x64
Uninstallable=no
CreateUninstallRegKey=no
UsePreviousAppDir=no
#else
DisableDirPage=no
OutputBaseFilename=ClipLink-Setup-win-x64
#endif
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\ClipLink.exe
CloseApplications=yes

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Files]
#ifdef Lite
Source: "..\out\portable\ClipLink.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\out\portable\ClipLink.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\out\portable\ClipLink.deps.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\out\portable\ClipLink.runtimeconfig.json"; DestDir: "{app}"; Flags: ignoreversion
#else
Source: "..\out\client\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
#endif
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

#ifndef Lite
[Icons]
Name: "{userprograms}\ClipLink"; Filename: "{app}\ClipLink.exe"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "ClipLink"; ValueData: """{app}\ClipLink.exe"" --tray"; Check: StartupEnabled
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "ClipLink"; Flags: uninsdeletevalue
#endif

[Run]
Filename: "{app}\ClipLink.exe"; Flags: postinstall nowait skipifsilent
Filename: "{app}\ClipLink.exe"; Flags: nowait skipifnotsilent; Check: IsAppUpdate

[Code]
function StartupEnabled(): Boolean;
begin
  Result := RegValueExists(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'ClipLink');
end;

function IsAppUpdate(): Boolean;
begin
  Result := ExpandConstant('{param:CLIPLINKUPDATE|0}') = '1';
end;
