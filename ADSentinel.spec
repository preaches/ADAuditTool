# -*- mode: python ; coding: utf-8 -*-
# Same as the window build in build.ps1: python -m PyInstaller ADSentinel.spec
from PyInstaller.utils.hooks import collect_submodules

a = Analysis(['adsentinel_exe.py'], pathex=['.'], hiddenimports=collect_submodules('adsentinel'),
             excludes=['unittest'], noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name='ADSentinel', debug=False, strip=False,
          upx=True, console=False, icon='assets/ADSentinel.ico', version='assets/version.txt')
