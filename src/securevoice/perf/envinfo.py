"""Environment metadata written next to every measurement CSV (meta.json)."""

from __future__ import annotations

import datetime as dt
import importlib.metadata as md
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

from ..version import build_id, version_string

PACKAGES = ["cryptography", "numpy", "sounddevice", "PySide6-Essentials", "pytest", "matplotlib"]


def _cpu_name() -> str:
    if sys.platform == "win32":
        try:
            import winreg  # noqa: PLC0415
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as k:
                return str(winreg.QueryValueEx(k, "ProcessorNameString")[0]).strip()
        except OSError:
            pass
    return platform.processor() or "unknown"


def _ram_gb() -> float | None:
    if sys.platform != "win32":
        return None
    import ctypes  # noqa: PLC0415

    class MS(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
    m = MS()
    m.dwLength = ctypes.sizeof(MS)
    if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
        return round(m.ullTotalPhys / 2**30, 1)
    return None


def _power() -> dict:
    out: dict = {}
    if sys.platform != "win32":
        return out
    import ctypes  # noqa: PLC0415

    class SPS(ctypes.Structure):
        _fields_ = [("ACLineStatus", ctypes.c_ubyte), ("BatteryFlag", ctypes.c_ubyte),
                    ("BatteryLifePercent", ctypes.c_ubyte), ("SystemStatusFlag", ctypes.c_ubyte),
                    ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]
    s = SPS()
    if ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s)):
        out["ac_power"] = {0: False, 1: True}.get(s.ACLineStatus, None)
        out["battery_pct"] = None if s.BatteryLifePercent == 255 else s.BatteryLifePercent
    try:
        r = subprocess.run(["powercfg", "/getactivescheme"], capture_output=True, text=True, timeout=5)
        out["power_scheme"] = r.stdout.strip().split("(")[-1].rstrip(")") if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        out["power_scheme"] = None
    return out


def environment() -> dict:
    vers = {}
    for p in PACKAGES:
        try:
            vers[p] = md.version(p)
        except md.PackageNotFoundError:
            vers[p] = None
    return {"timestamp": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "securevoice": version_string(), "build_id": build_id(),
            "python": platform.python_version(), "os": f"{platform.system()} {platform.release()} {platform.version()}",
            "machine": platform.machine(), "cpu": _cpu_name(), "logical_cores": os.cpu_count(), "ram_gb": _ram_gb(),
            "power": _power(), "packages": vers}


def write_meta(out_dir: str | Path, **settings) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "meta.json"
    path.write_text(json.dumps({"environment": environment(), "settings": settings}, indent=1, default=str),
                    encoding="utf-8", newline="\n")
    return path
