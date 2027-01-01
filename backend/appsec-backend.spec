# -*- mode: python ; coding: utf-8 -*-
# One-file console executable. The desktop shell starts it with CREATE_NO_WINDOW, so no console is visible.
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

hidden = (collect_submodules("uvicorn") + collect_submodules("anyio") + collect_submodules("dns")
          + ["demo_target", "demo_target.app", "h11"])
datas = collect_data_files("certifi")

a = Analysis(["main.py"], pathex=[SPECPATH], binaries=[], datas=datas, hiddenimports=hidden,
             excludes=["tkinter", "playwright", "pytest"], noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name="appsec-backend", debug=False,
          bootloader_ignore_signals=False, strip=False, upx=False, console=True)
