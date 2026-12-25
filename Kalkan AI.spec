# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules

kalkan_hidden = collect_submodules('kalkan_ai')

a = Analysis(
    ['desktop_app.py'],
    pathex=[],
    binaries=[],
    datas=[('assets', 'assets'), ('kalkan_ai/locales', 'kalkan_ai/locales'), ('kalkan_ai/data', 'kalkan_ai/data')],
    hiddenimports=['keyring.backends.Windows', 'PySide6.QtSvg', *kalkan_hidden],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['streamlit', 'pandas', 'matplotlib', 'tkinter'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='Kalkan AI',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['assets/kalkan-logo.ico'],
    version='installer/version_info.txt',
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='Kalkan AI',
)
