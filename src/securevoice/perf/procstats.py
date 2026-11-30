"""Process CPU time and memory for the current process (Windows via ctypes; portable fallback).

CPU utilisation is derived from two samples of (kernel + user) CPU time and wall time:
    cpu_pct_one_core = 100 * d(cpu) / d(wall)            (100 % = one logical core fully busy)
    cpu_pct_machine  = cpu_pct_one_core / logical_cores  (Task Manager style, % of the whole machine)
"""

from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass
from typing import Optional

_WIN = sys.platform == "win32"

if _WIN:
    import ctypes
    from ctypes import wintypes

    class _FILETIME(ctypes.Structure):
        _fields_ = [("lo", wintypes.DWORD), ("hi", wintypes.DWORD)]

    class _PMC(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.GetCurrentProcess.restype = wintypes.HANDLE
    _k32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(_FILETIME)] * 4
    _k32.GetProcessTimes.restype = wintypes.BOOL
    _k32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PMC), wintypes.DWORD]
    _k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL


@dataclass(frozen=True)
class ProcSample:
    wall_s: float          # time.monotonic()
    cpu_s: float           # kernel + user CPU seconds of this process
    rss_bytes: Optional[int]
    peak_rss_bytes: Optional[int]


def sample() -> ProcSample:
    wall = time.monotonic()
    if _WIN:
        h = _k32.GetCurrentProcess()
        c, e, k, u = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
        if _k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
            cpu = (((k.hi << 32) | k.lo) + ((u.hi << 32) | u.lo)) / 1e7
        else:
            cpu = time.process_time()
        pmc = _PMC()
        pmc.cb = ctypes.sizeof(_PMC)
        if _k32.K32GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
            return ProcSample(wall, cpu, int(pmc.WorkingSetSize), int(pmc.PeakWorkingSetSize))
        return ProcSample(wall, cpu, None, None)
    t = os.times()
    rss = peak = None
    try:
        import resource  # noqa: PLC0415 (POSIX only)
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    except Exception:
        pass
    return ProcSample(wall, t.user + t.system, rss, peak)


def cpu_percent(a: ProcSample, b: ProcSample) -> tuple[float, float]:
    """(percent of one logical core, percent of the whole machine) between two samples."""
    dw = b.wall_s - a.wall_s
    if dw <= 0:
        return 0.0, 0.0
    one = 100.0 * (b.cpu_s - a.cpu_s) / dw
    return one, one / (os.cpu_count() or 1)
