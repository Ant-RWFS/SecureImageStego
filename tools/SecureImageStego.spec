# -*- mode: python ; coding: utf-8 -*-
import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules
import flet_desktop

ROOT = Path(SPECPATH).resolve().parent

_required = {
    "main script": ROOT / "Main.py",
    "native dlls": ROOT / "build" / "crypto",
    "app icon": ROOT / "asset" / "app.ico",
}
_missing = [f"{label}: {path}" for label, path in _required.items() if not path.exists()]
if _missing:
    raise SystemExit(
        "[spec] required paths are missing:\n  " + "\n  ".join(_missing) +
        "\n  build the native DLLs first: tools/build_msvc_cl.bat, "
        "tools/build_mingw64_gcc.bat or tools/build_linux_gcc.sh"
    )

# The .ico only matters for the Windows PE resource section; PyInstaller ignores
# it elsewhere, so pass it only on Windows.
_ICON = str(ROOT / "asset" / "app.ico") if sys.platform == "win32" else None

datas = [
    (str(ROOT / "build" / "crypto"), "build/crypto"),
    (str(ROOT / "asset" / "app.ico"), "asset"),
    (flet_desktop.get_package_bin_dir(), "flet_desktop/app"),
    *collect_data_files("stegosphere"),
]

hiddenimports = [
    *collect_submodules("stegosphere"),
    "flet_desktop.version",
    "src.Proccess.SelfTest",
]

a = Analysis(
    [str(ROOT / "Main.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    module_collection_mode={"stegosphere": "py"},
    excludes=["tkinter", "pydoc", "pip", "setuptools", "pkg_resources"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="SecureImageStego",
    console=False,
    upx=False,
    icon=_ICON
)
coll = COLLECT(exe, a.binaries, a.datas, name="SecureImageStego", upx=False)