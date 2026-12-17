#!/usr/bin/env python3
"""Cross-OS, cross-Python (3.9 - 3.14+) resilient dependency installer for Skandavel."""

from __future__ import annotations

import argparse
import importlib
import platform
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
CORE_REQS = BACKEND_DIR / "requirements-minimal.txt"


def _pip_install(args: list[str]) -> bool:
    cmd = [sys.executable, "-m", "pip", "install", *args]
    res = subprocess.run(cmd)
    return res.returncode == 0


def check_environment() -> int:
    """Inspect active Python version, OS, and available core/optional modules."""
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    print(f"Python  : {py_ver} ({sys.executable})")
    print(f"Platform: {platform.system()} {platform.release()} ({platform.machine()})")

    core_mods = ["fastapi", "uvicorn", "multipart", "aiofiles", "pefile", "elftools", "jsonschema"]
    opt_mods = {"yara": "yara-python", "capstone": "capstone", "magic": "python-magic", "httpx": "httpx"}

    missing_core = []
    for mod in core_mods:
        try:
            importlib.import_module(mod)
            print(f"  [OK] core: {mod}")
        except Exception as exc:
            print(f"  [MISSING] core: {mod} ({exc})")
            missing_core.append(mod)

    for mod, pkg in opt_mods.items():
        try:
            importlib.import_module(mod)
            print(f"  [OK] optional: {pkg}")
        except Exception:
            print(f"  [FALLBACK] optional: {pkg} not loaded (Skandavel built-in fallback active)")

    return 1 if missing_core else 0


def install_all() -> int:
    """Install guaranteed core dependencies, then best-effort native accelerators."""
    if sys.version_info < (3, 9):
        print(f"[ERROR] Python 3.9+ is required (detected {sys.version.split()[0]}).", file=sys.stderr)
        return 1

    print(f"[*] Target Python: {sys.version.split()[0]} on {platform.system()} ({platform.machine()})")
    _pip_install(["--upgrade", "pip", "setuptools", "wheel"])

    print(f"[*] Installing core cross-platform dependencies from {CORE_REQS.name}...")
    if not _pip_install(["-r", str(CORE_REQS)]):
        print("[ERROR] Core dependency installation failed.", file=sys.stderr)
        return 1

    optional_specs = ["yara-python>=4.5.0", "capstone>=5.0.7"]
    if sys.platform == "win32":
        if platform.machine().upper() in {"AMD64", "X86_64"}:
            optional_specs.append("python-magic-bin>=0.4.14")
    else:
        optional_specs.append("python-magic>=0.4.27")

    for spec in optional_specs:
        print(f"[*] Installing optional accelerator: {spec}")
        if not _pip_install(["--prefer-binary", spec]):
            print(f"[WARN] Could not install {spec} for this OS/Python build; Skandavel will use built-in fallback.")

    print("\n[*] Verifying installed modules...")
    return check_environment()


def main() -> int:
    parser = argparse.ArgumentParser(description="Skandavel cross-OS dependency installer & checker")
    parser.add_argument("--check", action="store_true", help="Inspect current Python environment without installing packages.")
    args = parser.parse_args()
    return check_environment() if args.check else install_all()


if __name__ == "__main__":
    raise SystemExit(main())
