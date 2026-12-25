@echo off
setlocal EnableExtensions
chcp 65001 >nul
title Kalkan AI — Temiz Windows EXE Derleyici

set "SCRIPT_DIR=%~dp0"
cd /d "%SCRIPT_DIR%"
if errorlevel 1 (
    echo [HATA] Proje çalışma dizinine geçilemedi: "%SCRIPT_DIR%"
    echo.
    pause
    exit /b 1
)

set "NO_PAUSE=0"
set "CUSTOM_DIST="

:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="--no-pause" set "NO_PAUSE=1"
if /I "%~1"=="--distpath" (
    set "CUSTOM_DIST=%~2"
    shift /1
)
shift /1
goto parse_args

:args_done
if not defined CUSTOM_DIST set "CUSTOM_DIST=%SCRIPT_DIR%dist"
set "WORK_DIR=%TEMP%\kalkan_ai_pyinstaller_work"

echo ============================================================
echo   Kalkan AI — Tekrarlanabilir PyInstaller Derleme Aracı
echo ============================================================
echo Proje dizini  : %CD%
echo Çalışma dizini: %WORK_DIR%
echo Çıktı dizini  : %CUSTOM_DIST%
echo.

set "PYTHON_EXE="

if exist "%SCRIPT_DIR%.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%SCRIPT_DIR%.venv\Scripts\python.exe"
) else if exist "%SCRIPT_DIR%venv\Scripts\python.exe" (
    set "PYTHON_EXE=%SCRIPT_DIR%venv\Scripts\python.exe"
)

if not defined PYTHON_EXE (
    where py >nul 2>nul
    if not errorlevel 1 (
        for /f "usebackq delims=" %%I in (`py -3 -c "import sys; print(sys.executable)" 2^>nul`) do (
            if not defined PYTHON_EXE set "PYTHON_EXE=%%I"
        )
    )
)

if not defined PYTHON_EXE (
    for /f "usebackq delims=" %%I in (`python -c "import sys; print(sys.executable)" 2^>nul`) do (
        if not defined PYTHON_EXE set "PYTHON_EXE=%%I"
    )
)

if not defined PYTHON_EXE (
    if exist "%LOCALAPPDATA%\Python\bin\python.exe" (
        "%LOCALAPPDATA%\Python\bin\python.exe" -c "import sys" >nul 2>nul
        if not errorlevel 1 set "PYTHON_EXE=%LOCALAPPDATA%\Python\bin\python.exe"
    )
)

if not defined PYTHON_EXE (
    for /d %%D in ("%LOCALAPPDATA%\Python\pythoncore-*") do (
        if not defined PYTHON_EXE if exist "%%~fD\python.exe" (
            "%%~fD\python.exe" -c "import sys" >nul 2>nul
            if not errorlevel 1 set "PYTHON_EXE=%%~fD\python.exe"
        )
    )
)

if not defined PYTHON_EXE (
    for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python*") do (
        if not defined PYTHON_EXE if exist "%%~fD\python.exe" (
            "%%~fD\python.exe" -c "import sys" >nul 2>nul
            if not errorlevel 1 set "PYTHON_EXE=%%~fD\python.exe"
        )
    )
)

if not defined PYTHON_EXE (
    echo [HATA] Çalışır durumda Python 3 yorumlayıcısı bulunamadı.
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

echo [OK] Python: "%PYTHON_EXE%"

"%PYTHON_EXE%" -c "import importlib.util, sys; mods=('PyInstaller','PySide6','PySide6.QtSvg','pydantic','requests','openai','keyring'); missing=[m for m in mods if importlib.util.find_spec(m) is None]; sys.stderr.write('Eksik paketler: ' + ', '.join(missing) + '\n') if missing else None; sys.exit(1 if missing else 0)"
if errorlevel 1 (
    echo.
    echo [HATA] Derleme için gerekli paketler eksik.
    echo   "%PYTHON_EXE%" -m pip install -r requirements.txt pyinstaller
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

if not exist "%SCRIPT_DIR%Kalkan AI.spec" (
    echo [HATA] Spec dosyası bulunamadı: "%SCRIPT_DIR%Kalkan AI.spec"
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

echo [OK] Paketler doğrulandı. Temiz PyInstaller derlemesi başlatılıyor...
echo.
set "PYTHONUTF8=1"
"%PYTHON_EXE%" -m PyInstaller --noconfirm --clean --workpath "%WORK_DIR%" --distpath "%CUSTOM_DIST%" "%SCRIPT_DIR%Kalkan AI.spec"
set "BUILD_EXIT=%ERRORLEVEL%"

if not "%BUILD_EXIT%"=="0" (
    echo.
    echo [HATA] PyInstaller derlemesi başarısız oldu ^(Kod: %BUILD_EXIT%^).
    if "%NO_PAUSE%"=="0" pause
    exit /b %BUILD_EXIT%
)

echo.
echo ============================================================
echo [OK] Derleme başarıyla tamamlandı!
echo Çıktı: "%CUSTOM_DIST%\Kalkan AI\Kalkan AI.exe"
echo ============================================================
if "%NO_PAUSE%"=="0" pause
endlocal
exit /b 0
