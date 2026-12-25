@echo off
setlocal EnableExtensions
chcp 65001 >nul
title Kalkan AI — Windows Installer ve Portable Sürüm Paketleyici

set "SCRIPT_DIR=%~dp0"
cd /d "%SCRIPT_DIR%"
if errorlevel 1 (
    echo [HATA] Proje çalışma dizinine geçilemedi: "%SCRIPT_DIR%"
    pause
    exit /b 1
)

set "APP_VERSION=1.3.0"
set "REBUILD_EXE=0"
set "NO_PAUSE=0"
set "DIST_ROOT="

:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="--rebuild-exe" set "REBUILD_EXE=1"
if /I "%~1"=="--no-pause" set "NO_PAUSE=1"
if /I "%~1"=="--dist-root" (
    set "DIST_ROOT=%~2"
    shift /1
)
shift /1
goto parse_args

:args_done
if not defined DIST_ROOT set "DIST_ROOT=%SCRIPT_DIR%release\dist_v%APP_VERSION%"
set "DIST_APP_DIR=%DIST_ROOT%\Kalkan AI"
echo ============================================================
echo   Kalkan AI v%APP_VERSION% — Dağıtım Paketleyici
echo ============================================================
echo Proje dizini: %CD%
echo Kaynak EXE  : %DIST_APP_DIR%
echo.

if "%REBUILD_EXE%"=="1" (
    echo [ADIM 1/4] Temiz PyInstaller EXE derlemesi başlatılıyor...
    call "%SCRIPT_DIR%build_exe.bat" --no-pause --distpath "%DIST_ROOT%"
    if errorlevel 1 (
        echo [HATA] EXE derlemesi başarısız oldu.
        if "%NO_PAUSE%"=="0" pause
        exit /b 1
    )
) else (
    echo [ADIM 1/4] Mevcut paket dizini kontrol ediliyor...
)

if not exist "%DIST_APP_DIR%\Kalkan AI.exe" (
    if exist "%SCRIPT_DIR%dist\Kalkan AI\Kalkan AI.exe" (
        set "DIST_APP_DIR=%SCRIPT_DIR%dist\Kalkan AI"
    ) else (
        echo [HATA] "Kalkan AI.exe" bulunamadı: "%DIST_APP_DIR%"
        echo Önce build_exe.bat çalıştırın veya bu betiği --rebuild-exe ile çağırın.
        if "%NO_PAUSE%"=="0" pause
        exit /b 1
    )
)
echo [OK] EXE doğrulandı: "%DIST_APP_DIR%\Kalkan AI.exe"

set "ISCC_EXE="
if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" (
    set "ISCC_EXE=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
) else if exist "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" (
    set "ISCC_EXE=C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
) else if exist "C:\Program Files\Inno Setup 6\ISCC.exe" (
    set "ISCC_EXE=C:\Program Files\Inno Setup 6\ISCC.exe"
) else (
    for /f "usebackq delims=" %%I in (`where ISCC 2^>nul`) do (
        if not defined ISCC_EXE set "ISCC_EXE=%%I"
    )
)

if not defined ISCC_EXE (
    echo [HATA] Inno Setup 6 ^(ISCC.exe^) bulunamadı.
    echo Kurulum için: winget install --id JRSoftware.InnoSetup --scope user
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)
echo [OK] Inno Setup derleyici: "%ISCC_EXE%"

if not exist "%SCRIPT_DIR%release" mkdir "%SCRIPT_DIR%release"

echo.
echo [ADIM 2/4] KalkanAI_Setup_v%APP_VERSION%.exe derleniyor...
"%ISCC_EXE%" /DMyAppVersion=%APP_VERSION% "/DMyDistDir=%DIST_APP_DIR%" "%SCRIPT_DIR%installer\KalkanAI.iss"
if errorlevel 1 (
    echo [HATA] Inno Setup kurulum paketi oluşturulamadı.
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

echo.
echo [ADIM 3/4] KalkanAI_Portable_v%APP_VERSION%.zip oluşturuluyor...
set "PORTABLE_ZIP=%SCRIPT_DIR%release\KalkanAI_Portable_v%APP_VERSION%.zip"
if exist "%PORTABLE_ZIP%" del /f /q "%PORTABLE_ZIP%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Compress-Archive -Path '%DIST_APP_DIR%' -DestinationPath '%PORTABLE_ZIP%' -CompressionLevel Optimal -Force"
if errorlevel 1 (
    echo [HATA] Portable ZIP arşivi oluşturulamadı.
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

echo.
echo [ADIM 4/4] SHA256SUMS_v%APP_VERSION%.txt doğrulama özetleri yazılıyor...
set "CHECKSUM_FILE=%SCRIPT_DIR%release\SHA256SUMS_v%APP_VERSION%.txt"
set "HASH_PY="
for /d %%D in ("%LOCALAPPDATA%\Python\pythoncore-*") do if not defined HASH_PY if exist "%%~fD\python.exe" set "HASH_PY=%%~fD\python.exe"
if not defined HASH_PY for /f "usebackq delims=" %%I in (`where python 2^>nul`) do if not defined HASH_PY set "HASH_PY=%%I"
if defined HASH_PY goto hash_with_python
goto hash_with_dotnet

:hash_with_python
"%HASH_PY%" -c "import hashlib, pathlib, sys; files = [pathlib.Path(p) for p in sys.argv[2:]]; lines = [f'{hashlib.sha256(p.read_bytes()).hexdigest().upper()}  {p.name}' for p in files]; pathlib.Path(sys.argv[1]).write_text('\n'.join(lines) + '\n', encoding='utf-8')" "%CHECKSUM_FILE%" "%SCRIPT_DIR%release\KalkanAI_Setup_v%APP_VERSION%.exe" "%SCRIPT_DIR%release\KalkanAI_Portable_v%APP_VERSION%.zip"
goto hash_done

:hash_with_dotnet
powershell -NoProfile -ExecutionPolicy Bypass -Command "$sha=[System.Security.Cryptography.SHA256]::Create(); $files=@('%SCRIPT_DIR%release\KalkanAI_Setup_v%APP_VERSION%.exe','%SCRIPT_DIR%release\KalkanAI_Portable_v%APP_VERSION%.zip'); $lines=foreach($f in $files){$fs=[System.IO.File]::OpenRead($f); try{$h=[System.BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-','').ToUpperInvariant()}finally{$fs.Dispose()}; \"$h  $([System.IO.Path]::GetFileName($f))\"}; [System.IO.File]::WriteAllLines('%CHECKSUM_FILE%', $lines, (New-Object System.Text.UTF8Encoding($false)))"

:hash_done
if errorlevel 1 (
    echo [HATA] SHA256SUMS_v%APP_VERSION%.txt oluşturulamadı.
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

echo.
echo ============================================================
echo [OK] Kalkan AI v%APP_VERSION% dağıtım paketleri hazır!
echo   Setup   : "%SCRIPT_DIR%release\KalkanAI_Setup_v%APP_VERSION%.exe"
echo   Portable: "%SCRIPT_DIR%release\KalkanAI_Portable_v%APP_VERSION%.zip"
echo   SHA-256 : "%CHECKSUM_FILE%"
echo ============================================================
if "%NO_PAUSE%"=="0" pause
endlocal
exit /b 0
