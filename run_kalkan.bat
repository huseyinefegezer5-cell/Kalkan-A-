@echo off
setlocal EnableExtensions
chcp 65001 >nul
title Kalkan AI — Yerel SOC Masaüstü Uygulaması

rem Çalışma dizinini bu dosyanın bulunduğu proje klasörüne ayarla
cd /d "%~dp0"
if errorlevel 1 (
    echo [HATA] Proje çalışma dizinine geçilemedi: "%~dp0"
    echo.
    pause
    exit /b 1
)

echo ============================================================
echo   Kalkan AI — Yerel SOC Masaüstü Başlatıcı
echo ============================================================
echo Proje dizini: %CD%
echo.

rem 1) Python yorumlayıcısını sırasıyla tespit et:
rem    .venv -> venv -> py -3 -> PATH python -> LOCALAPPDATA Python kurulumları
set "PYTHON_EXE="

if exist "%~dp0.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0.venv\Scripts\python.exe"
    echo [OK] Sanal ortam bulundu: .venv
) else if exist "%~dp0venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0venv\Scripts\python.exe"
    echo [OK] Sanal ortam bulundu: venv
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
    echo Lütfen Python 3.10+ kurulu olduğundan veya .venv oluşturulduğundan emin olun.
    echo.
    pause
    exit /b 1
)

echo [OK] Kullanılacak Python: "%PYTHON_EXE%"

if not exist "%~dp0desktop_app.py" (
    echo [HATA] Giriş dosyası bulunamadı: "%~dp0desktop_app.py"
    echo.
    pause
    exit /b 1
)

rem 2) Temel bağımlılıkları doğrula (gerçek kullanıcı veritabanına dokunmadan)
echo Bağımlılıklar kontrol ediliyor...
"%PYTHON_EXE%" -c "import importlib.util, sys; mods=('PySide6','PySide6.QtSvg','pydantic','requests','openai','keyring'); missing=[m for m in mods if importlib.util.find_spec(m) is None]; sys.stderr.write('Eksik paketler: ' + ', '.join(missing) + '\n') if missing else None; sys.exit(1 if missing else 0)"
if errorlevel 1 (
    echo.
    echo [HATA] Gerekli Python bağımlılıkları eksik.
    echo Yüklemek için şu komutu çalıştırabilirsiniz:
    echo   "%PYTHON_EXE%" -m pip install -r requirements.txt
    echo.
    pause
    exit /b 1
)

echo [OK] Bağımlılık kontrolü başarılı.
if /I "%~1"=="--check-only" (
    echo [OK] Ortam ve bağımlılık doğrulaması tamamlandı ^(--check-only^).
    endlocal
    exit /b 0
)
echo Kalkan AI başlatılıyor ^(yönetici yetkisi gerekmez, mevcut kullanıcı verileri korunur^)...
echo.

rem 3) Masaüstü uygulamasını standart kullanıcı yetkisiyle başlat
set "PYTHONUTF8=1"
"%PYTHON_EXE%" "%~dp0desktop_app.py"
set "APP_EXIT=%ERRORLEVEL%"

if not "%APP_EXIT%"=="0" (
    echo.
    echo ============================================================
    echo [HATA] Kalkan AI beklenmedik bir hata ile kapandı ^(Kod: %APP_EXIT%^).
    echo Yukarıdaki hata çıktısını inceleyebilirsiniz.
    echo Kullanıcı verileri konumu: %%LOCALAPPDATA%%\KalkanAI
    echo ============================================================
    echo.
    pause
    exit /b %APP_EXIT%
)

endlocal
exit /b 0
