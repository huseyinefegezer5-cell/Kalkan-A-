; =============================================================================
; Kalkan AI — Windows Kurulum Betiği (Inno Setup 6)
; Gizlilik odaklı, yönetici yetkisi gerektirmeyen ve kullanıcı verilerini
; (%LOCALAPPDATA%\KalkanAI) kurulum/yükseltme/kaldırma boyunca koruyan yapı.
; =============================================================================

#ifndef MyAppVersion
  #define MyAppVersion "1.4.0"
#endif
#ifndef MyDistDir
  #define MyDistDir "..\dist\Kalkan AI"
#endif
#define MyAppName "Kalkan AI"
#define MyAppPublisher "Kalkan AI"
#define MyAppExeName "Kalkan AI.exe"
#define MyAppId "{{7A6D4C1E-9B2F-4F81-A6D2-3E91F0C84B52}"
#define MyAppUserModelId "KalkanAI.LocalSOC.Desktop"

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\release
OutputBaseFilename=KalkanAI_Setup_v{#MyAppVersion}
SetupIconFile=..\assets\kalkan-logo.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
AppMutex=KalkanAI_Desktop_SingleInstance
InfoBeforeFile=INFO_BEFORE_TR.txt
InfoAfterFile=INFO_AFTER_TR.txt
VersionInfoVersion=1.4.0.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=Kalkan AI — Yerel SOC ve Oltalama Analiz Platformu Kurulum Sihirbazı
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion=1.4.0.0
VersionInfoProductTextVersion={#MyAppVersion}

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#MyDistDir}\Kalkan AI.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#MyDistDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "Kalkan AI.exe"

[Icons]
Name: "{autoprograms}\{#MyAppName}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#MyAppExeName}"; Comment: "Kalkan AI — Yerel SOC ve Oltalama Analiz Platformu"; AppUserModelID: "{#MyAppUserModelId}"
Name: "{autoprograms}\{#MyAppName}\{#MyAppName} Kaldır"; Filename: "{uninstallexe}"; Comment: "Kalkan AI uygulamasını kaldır (kullanıcı veritabanı korunur)"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#MyAppExeName}"; Comment: "Kalkan AI — Yerel SOC ve Oltalama Analiz Platformu"; AppUserModelID: "{#MyAppUserModelId}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) then
  begin
    MsgBox(
      'Kalkan AI uygulaması kaldırıldı.' + #13#10 + #13#10 +
      'Yerel SOC veritabanınız, yedekleriniz ve ayarlarınız veri kaybını önlemek ' +
      'amacıyla korundu:' + #13#10 +
      ExpandConstant('{localappdata}\KalkanAI') + #13#10 + #13#10 +
      'İsterseniz bu klasörü sonradan el ile silebilirsiniz.',
      mbInformation,
      MB_OK
    );
  end;
end;
