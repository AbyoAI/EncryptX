; ============================================================================
;  EncryptX installer (Inno Setup 6.3+)
;  Installs the program per-user (no admin) and writes the Explorer menu keys:
;
;      EncryptX  >  Encrypt     (files + folders)
;                >  Decrypt     (.encx files only)
;                >  Checksum    (files + folders)
;
;  Every key below is removed again by the uninstaller (uninsdeletekey).
;  Build:  ISCC installer\EncryptX.iss      (after PyInstaller, see build.bat)
; ============================================================================

#define AppName    "EncryptX"
#define AppVersion "2.2.0"
#define AppExe     "EncryptX.exe"

[Setup]
AppId={{B7D4E2A1-3C5F-4A8B-9E6D-1F2A3B4C5D6E}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppName}
DefaultDirName={autopf}\{#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename={#AppName}-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\assets\icon.ico
ChangesAssociations=yes
UninstallDisplayIcon={app}\{#AppExe}

[Tasks]
Name: "contextmenu"; Description: "Add EncryptX to the right-click menu"; GroupDescription: "Integration:"
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "..\dist\EncryptX\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\assets\file_icon.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}";  Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; ---- right-click on a FILE ---------------------------------------------------
Root: HKCU; Subkey: "Software\Classes\*\shell\EncryptX"; ValueType: string; ValueName: "MUIVerb"; ValueData: "EncryptX"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\EncryptX"; ValueType: string; ValueName: "SubCommands"; ValueData: ""; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\EncryptX"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#AppExe}"",0"; Tasks: contextmenu

Root: HKCU; Subkey: "Software\Classes\*\shell\EncryptX\shell\01_encrypt"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Encrypt"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\EncryptX\shell\01_encrypt\command"; ValueType: string; ValueData: """{app}\{#AppExe}"" encrypt ""%1"""; Tasks: contextmenu

Root: HKCU; Subkey: "Software\Classes\*\shell\EncryptX\shell\02_decrypt"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Decrypt"; Tasks: contextmenu
; Explorer filter: show "Decrypt" only on .encx files
Root: HKCU; Subkey: "Software\Classes\*\shell\EncryptX\shell\02_decrypt"; ValueType: string; ValueName: "AppliesTo"; ValueData: "System.FileExtension:="".encx"""; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\EncryptX\shell\02_decrypt\command"; ValueType: string; ValueData: """{app}\{#AppExe}"" decrypt ""%1"""; Tasks: contextmenu

Root: HKCU; Subkey: "Software\Classes\*\shell\EncryptX\shell\03_checksum"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Checksum"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\EncryptX\shell\03_checksum\command"; ValueType: string; ValueData: """{app}\{#AppExe}"" checksum ""%1"""; Tasks: contextmenu

; ---- right-click on a FOLDER -------------------------------------------------
Root: HKCU; Subkey: "Software\Classes\Directory\shell\EncryptX"; ValueType: string; ValueName: "MUIVerb"; ValueData: "EncryptX"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\EncryptX"; ValueType: string; ValueName: "SubCommands"; ValueData: ""; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\EncryptX"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#AppExe}"",0"; Tasks: contextmenu

Root: HKCU; Subkey: "Software\Classes\Directory\shell\EncryptX\shell\01_encrypt"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Encrypt"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\EncryptX\shell\01_encrypt\command"; ValueType: string; ValueData: """{app}\{#AppExe}"" encrypt ""%1"""; Tasks: contextmenu

Root: HKCU; Subkey: "Software\Classes\Directory\shell\EncryptX\shell\02_checksum"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Checksum"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\EncryptX\shell\02_checksum\command"; ValueType: string; ValueData: """{app}\{#AppExe}"" checksum ""%1"""; Tasks: contextmenu

; ---- .encx files: icon + double-click = Decrypt (always installed) ---------------
Root: HKCU; Subkey: "Software\Classes\.encx"; ValueType: string; ValueData: "EncryptX.File"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\EncryptX.File"; ValueType: string; ValueData: "EncryptX encrypted file"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\EncryptX.File\DefaultIcon"; ValueType: string; ValueData: "{app}\file_icon.ico"
Root: HKCU; Subkey: "Software\Classes\EncryptX.File\shell\open\command"; ValueType: string; ValueData: """{app}\{#AppExe}"" decrypt ""%1"""

[Run]
Filename: "{app}\{#AppExe}"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent
