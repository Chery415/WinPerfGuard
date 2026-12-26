# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller --onedir build specification for WinPerfGuard v1.2."""

import os

block_cipher = None

PROJECT_ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
SRC_DIR = os.path.join(PROJECT_ROOT, "src")
ENTRY_SCRIPT = os.path.join(SRC_DIR, "winperfguard", "main.py")
VERSION_FILE = os.path.join(SPECPATH, "version_info.txt")

EXCLUDES = [
    "pandas",
    "numpy",
    "matplotlib",
    "scipy",
    "PyQt5",
    "PyQt6",
    "PySide6",
    "wmi",
    "win32com",
    "weasyprint",
    "pytest",
    "IPython",
    "jupyter",
    "notebook",
]

HIDDEN_IMPORTS = [
    "pystray._win32",
    "winperfguard.ui.tray_app",
    "winperfguard.ui.export_dialog",
    "winperfguard.analyzer.offline_analyzer",
    "winperfguard.analyzer.ai_provider",
    "winperfguard.exporter.base",
    "winperfguard.exporter.html_exporter",
    "winperfguard.exporter.docx_exporter",
    "winperfguard.exporter.pdf_exporter",
    "winperfguard.exporter.md_exporter",
    "winperfguard.exporter.ai_bundle_exporter",
]

a = Analysis(
    [ENTRY_SCRIPT],
    pathex=[SRC_DIR],
    binaries=[],
    datas=[],
    hiddenimports=HIDDEN_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="WinPerfGuard",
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
    version=VERSION_FILE,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="WinPerfGuard",
)
