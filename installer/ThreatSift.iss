; Step 6: the ThreatSift installer (Inno Setup 6, https://jrsoftware.org/isinfo.php).
; Build build_exe.bat first (it makes dist\ThreatSift\), then build_installer.bat compiles this file into
; installer\Output\ThreatSift-Setup.exe.

[Setup]
; A fixed ID, so a newer installer updates this installation instead of adding a second one
AppId={{7C1F9BC1-D574-4662-9780-97DE95AAD288}
AppName=ThreatSift
AppVersion=2.0.0
AppPublisher=Mustafa (UNITEN Final Year Project)
; Install for this Windows user only: no administrator rights needed (like ThreatSift's own registration)
PrivilegesRequired=lowest
DefaultDirName={localappdata}\Programs\ThreatSift
DefaultGroupName=ThreatSift
DisableProgramGroupPage=yes
OutputDir=Output
OutputBaseFilename=ThreatSift-Setup
SetupIconFile=..\desktop\ThreatSift.ico
UninstallDisplayIcon={app}\ThreatSift.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; ThreatSift is a 64-bit program
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Tasks]
Name: "desktopicon"; Description: "Put a ThreatSift icon on the Desktop"; GroupDescription: "Icons:"

[Files]
; Everything PyInstaller put in dist\ThreatSift (the program, Python, Qt, the AI model, fonts ...)
Source: "..\dist\ThreatSift\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\ThreatSift"; Filename: "{app}\ThreatSift.exe"
Name: "{autodesktop}\ThreatSift"; Filename: "{app}\ThreatSift.exe"; Tasks: desktopicon

[Run]
; Start ThreatSift at the end: on its first start it asks to turn on protection for links and files
Filename: "{app}\ThreatSift.exe"; Description: "Start ThreatSift now"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; 1. Close ThreatSift if it is running, so its files can be deleted
Filename: "{sys}\taskkill.exe"; Parameters: "/IM ThreatSift.exe /F"; Flags: runhidden; RunOnceId: "CloseThreatSift"
; 2. Remove ThreatSift from Windows (link and file-type handler, right-click menu, start with Windows), so no
;    link or file is left pointing at a deleted program. The user's history in %APPDATA%\ThreatSift is kept.
Filename: "{app}\ThreatSift.exe"; Parameters: "--unregister"; Flags: runhidden waituntilterminated; RunOnceId: "UnregisterThreatSift"
