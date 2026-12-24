# -*- mode: python ; coding: utf-8 -*-
# Spec de PyInstaller para empaquetar KN3-Security (Kali Linux x64)

from pathlib import Path

repo_root = Path(SPECPATH).resolve().parents[1]  # noqa: F821
src_dir = repo_root / "src"

a = Analysis(  # noqa: F821
    [str(src_dir / "kn3_security" / "app.py")],
    pathex=[str(src_dir)],
    datas=[(str(src_dir / "kn3_security" / "ui" / "theme.qss"), "kn3_security/ui")],
    hiddenimports=["kn3_security.cli"],
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)  # noqa: F821
exe = EXE(  # noqa: F821
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="kn3-security",
    debug=False,
    strip=False,
    upx=False,
    console=False,
)
