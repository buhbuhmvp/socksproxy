# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for the SOCKS proxy GUI.
#
# Not much to declare: the whole program is standard library (socket, ssl, select, urllib, tkinter),
# so there is no third-party package to collect and no lazy import to force. That is deliberate - a
# proxy that needs a dependency is a proxy that breaks when the dependency moves.
#
# console=False because it is a windowed tool, and it keeps its own log in the window. Nothing is
# hidden by that: every connection the engine makes is written into the CONNECTIONS pane.
from PyInstaller.utils.hooks import collect_submodules

# ttk is imported for the profile combobox. PyInstaller's tkinter hook usually finds it, but the
# themed widget set loads its own submodules lazily, and a missing one shows up as a combobox that
# exists and does not work. Cheap to state explicitly.
import sys

hiddenimports = []
hiddenimports += collect_submodules('tkinter.ttk') or []
hiddenimports += ['tkinter', 'tkinter.ttk', 'tkinter.scrolledtext', 'tkinter.messagebox']

# Same guard as the other launchers: fail loudly rather than ship a binary whose widgets are missing.
for mod in ('tkinter', 'ssl'):
    try:
        __import__(mod)
    except Exception as exc:
        raise SystemExit(
            "FATAL: %s is not importable by the interpreter running PyInstaller (%s): %s\n"
            "Build with the interpreter that provides it." % (mod, sys.executable, exc))

a = Analysis(
    ['socks_gui.py'],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='SocksProxy',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
