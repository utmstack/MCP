# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller build definition for the utmstack-mcp standalone binary.

Build:  pyinstaller --clean --noconfirm utmstack-mcp.spec
Output: dist/utmstack-mcp  (dist/utmstack-mcp.exe on Windows)
"""

import sys
from PyInstaller.utils.hooks import collect_submodules, collect_data_files

# The MCP SDK and pydantic resolve parts of themselves dynamically, so static
# analysis alone misses them.
hiddenimports = []

# Skip mcp.cli: it is the SDK's own command-line tool, it imports `typer` at
# module scope and calls sys.exit(1) when it is missing, and typer only ships
# with the mcp[cli] extra that we do not depend on. collect_submodules imports
# every submodule to walk it, so without this filter the build dies on any
# machine that lacks typer — which is every CI runner, and was invisible
# locally because typer had leaked into the development virtualenv.
# We only ever use mcp.server.fastmcp.
hiddenimports += collect_submodules("mcp", filter=lambda name: not name.startswith("mcp.cli"))
hiddenimports += collect_submodules("pydantic")
hiddenimports += ["pydantic_core", "dotenv", "httpx", "httpcore", "anyio", "certifi"]
hiddenimports += collect_submodules("utmstack_mcp")

# certifi's CA bundle must ship as data; without it a frozen binary cannot
# verify TLS at all — which matters now that verification defaults to on.
datas = collect_data_files("certifi")

a = Analysis(
    ["entrypoint.py"],
    pathex=["."],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "PIL", "pytest", "mcp.cli", "typer"],
    noarchive=False,
)

pyz = PYZ(a.pure)

# onedir, not onefile. A onefile build unpacks its whole archive to a temp
# directory on every launch, which measured ~4.7s to MCP-ready — over
# OpenCode's 5000ms default MCP startup timeout. onedir starts in ~0.3s.
# The installer hides the directory: it extracts to a lib dir and puts a
# symlink (or shim) on PATH, so the user still gets a single command.
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="utmstack-mcp",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="utmstack-mcp",
)
