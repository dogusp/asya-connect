; Asya Connect's installer for Windows (Inno Setup, tools.txt). build.sh compiles it:
;
;   ISCC /DVersion=<1.0.0-dev> /DNumbers=<1.0.0.0> /DBundle=<the folder to install> /O<where to> asya-connect.iss
;
; For one user and without administrator rights: into %LOCALAPPDATA%\Programs\Asya Connect, and what it writes to the registry is
; that user's. The vault, the connections and the settings are in %LOCALAPPDATA%\Asya Connect; neither an update nor the
; uninstaller touches them, and the uninstaller says where they are. Nothing is deleted that Asya Connect's own installer did
; not write: the files of a version are listed in asya-connect.files.

#define Name "Asya Connect"
#define Program "asya-connect"
#define Id "io.github.dogusp.AsyaConnect"
#define Site "https://github.com/dogusp/asya-connect"
#define Capabilities "Software\AsyaConnect\Capabilities"

[Setup]
AppId={#Id}
AppName={#Name}
AppVersion={#Version}
AppVerName={#Name} {#Version}
AppPublisher=dogusp
AppPublisherURL={#Site}
AppSupportURL={#Site}/issues
AppUpdatesURL={#Site}/releases
VersionInfoVersion={#Numbers}
PrivilegesRequired=lowest
SetupArchitecture=x64
ArchitecturesAllowed=x64compatible
; Windows 10, version 1809: the oldest for Qt 6.12 and for the worker's lock (docs/PORT.md 3).
MinVersion=10.0.17763
DefaultDirName={userpf}\{#Name}
; Another folder of the user's own can be given (/DIR=); PrepareToInstall looks at it.
DisableDirPage=yes
DisableProgramGroupPage=yes
UninstallDisplayName={#Name}
UninstallDisplayIcon={app}\{#Program}.exe
SetupIconFile=asya-connect.ico
OutputBaseFilename={#Program}-{#Version}-x86_64-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern dynamic
ChangesAssociations=yes
; A running Asya Connect is asked to end as when the user signs out: it closes its sessions and its sources.
; Its workers have no window to ask, and end with it.
CloseApplications=yes
CloseApplicationsFilter={#Program}.exe
RestartApplications=no
TimeStampsInUTC=yes

[Files]
Source: "{#Bundle}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
; Windows shows notifications only of a program whose entry in the Start menu has its id (docs/PORT.md 6.10).
Name: "{userprograms}\{#Name}"; Filename: "{app}\{#Program}.exe"; AppUserModelID: "{#Id}"; Comment: "Keep and open SSH, RDP and VNC connections"

[Registry]
; Asya Connect among the programs the user can choose for these links in Windows' settings. It takes none: the schemes' own
; keys (Software\Classes\ssh, rdp, vnc) belong to whoever has them, and are not written.
Root: HKCU; Subkey: "Software\Classes\AsyaConnect.ssh"; ValueType: string; ValueData: "SSH connection"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\AsyaConnect.ssh"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKCU; Subkey: "Software\Classes\AsyaConnect.ssh\DefaultIcon"; ValueType: string; ValueData: "{app}\{#Program}.exe,0"
Root: HKCU; Subkey: "Software\Classes\AsyaConnect.ssh\shell\open\command"; ValueType: string; ValueData: """{app}\{#Program}.exe"" -- ""%1"""
Root: HKCU; Subkey: "{#Capabilities}\URLAssociations"; ValueType: string; ValueName: "ssh"; ValueData: "AsyaConnect.ssh"
Root: HKCU; Subkey: "Software\Classes\AsyaConnect.rdp"; ValueType: string; ValueData: "RDP connection"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\AsyaConnect.rdp"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKCU; Subkey: "Software\Classes\AsyaConnect.rdp\DefaultIcon"; ValueType: string; ValueData: "{app}\{#Program}.exe,0"
Root: HKCU; Subkey: "Software\Classes\AsyaConnect.rdp\shell\open\command"; ValueType: string; ValueData: """{app}\{#Program}.exe"" -- ""%1"""
Root: HKCU; Subkey: "{#Capabilities}\URLAssociations"; ValueType: string; ValueName: "rdp"; ValueData: "AsyaConnect.rdp"
Root: HKCU; Subkey: "Software\Classes\AsyaConnect.vnc"; ValueType: string; ValueData: "VNC connection"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\AsyaConnect.vnc"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKCU; Subkey: "Software\Classes\AsyaConnect.vnc\DefaultIcon"; ValueType: string; ValueData: "{app}\{#Program}.exe,0"
Root: HKCU; Subkey: "Software\Classes\AsyaConnect.vnc\shell\open\command"; ValueType: string; ValueData: """{app}\{#Program}.exe"" -- ""%1"""
Root: HKCU; Subkey: "{#Capabilities}\URLAssociations"; ValueType: string; ValueName: "vnc"; ValueData: "AsyaConnect.vnc"
Root: HKCU; Subkey: "Software\AsyaConnect"; Flags: uninsdeletekey
Root: HKCU; Subkey: "{#Capabilities}"; ValueType: string; ValueName: "ApplicationName"; ValueData: "{#Name}"
Root: HKCU; Subkey: "{#Capabilities}"; ValueType: string; ValueName: "ApplicationDescription"; ValueData: "Keep and open SSH, RDP and VNC connections"
Root: HKCU; Subkey: "{#Capabilities}"; ValueType: string; ValueName: "ApplicationIcon"; ValueData: "{app}\{#Program}.exe,0"
Root: HKCU; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "AsyaConnect"; ValueData: "{#Capabilities}"; Flags: uninsdeletevalue

[Run]
Filename: "{app}\{#Program}.exe"; Description: "Start {#Name}"; Flags: nowait postinstall skipifsilent

[Code]
const
  { Written by build.sh: the id, then the path of every file of the version, one in a line. }
  FilesName = '{#Program}.files';
  IsALink = $400; { FILE_ATTRIBUTE_REPARSE_POINT }

var
  { The files of the version that is updated. }
  Before: TStringList;

{ What Asya Connect itself asked of Windows, for this user: the container its workers run in (crates/sandbox, made.rs), and
  that no crash report is made of its programs (app/src/raw/windows.rs). }
function DeleteAppContainerProfile(Name: String): HResult;
  external 'DeleteAppContainerProfile@userenv.dll stdcall delayload uninstallonly';
function WerRemoveExcludedApplication(Name: String; AllUsers: BOOL): HResult;
  external 'WerRemoveExcludedApplication@wer.dll stdcall delayload uninstallonly';

function DataFolder: String;
begin
  Result := ExpandConstant('{localappdata}\{#Name}');
end;

{ Whether `Inner` is `Outer` or lies in it. }
function IsWithin(Inner, Outer: String): Boolean;
begin
  Result := Pos(Lowercase(AddBackslash(Outer)), Lowercase(AddBackslash(Inner))) = 1;
end;

{ Whether `Folder` is the user's own, by its place: what lies in their profile only they, the administrators and the system may
  change, unless they opened it themselves. Anywhere else, `C:\` or another disk to begin with, other users may make or change files
  by what Windows sets there, and could put their own program in the place of ours. No link may lead out of the profile on the way.
  Who may change a folder is not read here: Asya Connect does that itself before it starts a program of its own
  (crates/sandbox, windows/program.rs), and then opens no session. }
function IsTheUsersOwn(Folder: String): Boolean;
var
  Profile, Part: String;
  Found: TFindRec;
begin
  Profile := RemoveBackslashUnlessRoot(GetEnv('USERPROFILE'));
  { Where it goes by itself, also where the user's folders are elsewhere. }
  Result := CompareText(Folder, ExpandConstant('{userpf}\{#Name}')) = 0;
  if Result or (Length(Profile) <= 3) or not IsWithin(Folder, Profile) then
    Exit;
  Result := True;
  Part := Folder;
  while Result and (Length(Part) > Length(Profile)) do
  begin
    { What is not there yet is no link. }
    if FindFirst(Part, Found) then
    begin
      Result := (Found.Attributes and IsALink) = 0;
      FindClose(Found);
    end;
    Part := ExtractFileDir(Part);
  end;
end;

{ Whether Windows has Asya Connect installed in this folder. }
function IsInstalledIn(Folder: String): Boolean;
var
  Place: String;
begin
  Result := RegQueryStringValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{#Id}_is1',
    'Inno Setup: App Path', Place) and
    (CompareText(RemoveBackslashUnlessRoot(Place), RemoveBackslashUnlessRoot(Folder)) = 0);
end;

{ Without a folder there is nothing in it. }
function IsEmpty(Folder: String): Boolean;
var
  Found: TFindRec;
begin
  Result := not FileExists(Folder);
  if FindFirst(AddBackslash(Folder) + '*', Found) then
  try
    repeat
      if (Found.Name <> '.') and (Found.Name <> '..') then
        Result := False;
    until not FindNext(Found);
  finally
    FindClose(Found);
  end;
end;

{ Also asked without a window: then the words are in the log, and Setup ends with an error. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Folder, Names: String;
begin
  Result := '';
  Before := TStringList.Create;
  Folder := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
  if IsWithin(Folder, DataFolder) or IsWithin(DataFolder, Folder) then
  begin
    Result := 'Asya Connect keeps your vault and connections in ' + DataFolder + ', so it can''t be installed there.';
    Exit;
  end;
  if not IsTheUsersOwn(Folder) then
  begin
    Result := 'Other users of this computer may be able to change files in ' + Folder + '. Asya Connect is installed only in a ' +
      'folder of your own, in ' + GetEnv('USERPROFILE') + '.';
    Exit;
  end;
  if IsInstalledIn(Folder) then
  begin
    Names := AddBackslash(Folder) + FilesName;
    if FileExists(Names) then
      Before.LoadFromFile(Names);
    { A list that is not ours names nothing that may be deleted. }
    if (Before.Count > 0) and (Before[0] <> '{#Id}') then
      Before.Clear;
  end
  else if not IsEmpty(Folder) then
    Result := 'There are other files in ' + Folder + '. Asya Connect doesn''t mix with them: choose an empty folder, or ' +
      'move them away and start this again.';
end;

{ Whether a line of the list is a path inside the folder, with no link to elsewhere on the way. }
function IsPlain(Folder, Name: String): Boolean;
var
  Found: TFindRec;
  At: Integer;
begin
  Result := (Name <> '') and (Name[1] <> '\') and (Pos(':', Name) = 0) and (Pos('/', Name) = 0) and (Pos('..', Name) = 0);
  for At := 2 to Length(Name) do
    if Result and (Name[At] = '\') then
    begin
      Result := FindFirst(AddBackslash(Folder) + Copy(Name, 1, At - 1), Found);
      if Result then
      begin
        Result := (Found.Attributes and IsALink) = 0;
        FindClose(Found);
      end;
    end;
end;

{ What the version before had and this one has not is deleted once the new one is there. }
procedure CurStepChanged(Step: TSetupStep);
var
  Now: TStringList;
  Folder, Parent: String;
  Line: Integer;
begin
  if (Step <> ssPostInstall) or (Before.Count = 0) then
    Exit;
  Folder := ExpandConstant('{app}');
  Now := TStringList.Create;
  try
    Now.LoadFromFile(AddBackslash(Folder) + FilesName);
    for Line := 1 to Before.Count - 1 do
      if (Now.IndexOf(Before[Line]) < 0) and IsPlain(Folder, Before[Line]) then
      begin
        if not DeleteFile(AddBackslash(Folder) + Before[Line]) then
          Log('Left behind: ' + Before[Line]);
        { A folder goes only when nothing is in it. }
        Parent := ExtractFileDir(Before[Line]);
        while (Parent <> '') and RemoveDir(AddBackslash(Folder) + Parent) do
          Parent := ExtractFileDir(Parent);
      end;
  finally
    Now.Free;
  end;
end;

{ Windows lets nobody write to a program that runs. }
function IsRunning: Boolean;
var
  Name: String;
  Opened: TFileStream;
begin
  Result := False;
  Name := ExpandConstant('{app}\{#Program}.exe');
  if FileExists(Name) then
  try
    Opened := TFileStream.Create(Name, fmOpenReadWrite);
    Opened.Free;
  except
    Result := True;
  end;
end;

function InitializeUninstall: Boolean;
begin
  Result := True;
  while Result and IsRunning do
    Result := SuppressibleMsgBox('Asya Connect is running. Close it, then go on.', mbError, MB_RETRYCANCEL, IDCANCEL) = IDRETRY;
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
begin
  if Step = usUninstall then
  try
    { What was never made is not there, and no error. }
    DeleteAppContainerProfile('{#Id}.worker');
    WerRemoveExcludedApplication('asya-connect.exe', False);
    WerRemoveExcludedApplication('asya-connect-worker.exe', False);
    WerRemoveExcludedApplication('asya-connect-dialogs.exe', False);
  except
    Log(GetExceptionMessage);
  end;
  if (Step = usPostUninstall) and DirExists(DataFolder) then
    SuppressibleMsgBox('Your vault, connections and settings are still there, for when you install Asya Connect again:' + #13#10 +
      #13#10 + DataFolder + #13#10 + #13#10 + 'If you no longer want them, delete that folder. Without a copy of it, what is in the ' +
      'vault can''t be had again.', mbInformation, MB_OK, IDOK);
end;
