"""Windows process inspection by executable path (ctypes, no WMI/PowerShell)."""

from __future__ import annotations

import ctypes
import os
import subprocess
import time
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .util import norm_win_path

TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE = 0x0001
SYNCHRONIZE = 0x00100000
STILL_ACTIVE = 259
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    name: str
    exe: str

    def to_dict(self) -> dict:
        return {"pid": self.pid, "name": self.name, "exe": self.exe}


if os.name == "nt":
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    _k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    _k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _k32.GetExitCodeProcess.restype = wintypes.BOOL
    _k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _k32.TerminateProcess.restype = wintypes.BOOL
    _k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32.WaitForSingleObject.restype = wintypes.DWORD

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    _k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _k32.Process32FirstW.restype = wintypes.BOOL
    _k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _k32.Process32NextW.restype = wintypes.BOOL


def _process_path(pid: int) -> str | None:
    if os.name != "nt":
        return None
    h = _k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        size = wintypes.DWORD(32768)
        buf = ctypes.create_unicode_buffer(size.value)
        if not _k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return None
        return buf.value
    finally:
        _k32.CloseHandle(h)


def list_processes() -> list[ProcessInfo]:
    if os.name != "nt":
        return []
    snap = _k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return []
    out: list[ProcessInfo] = []
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = _k32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            pid = int(entry.th32ProcessID)
            if pid:
                exe = _process_path(pid)
                if exe:
                    out.append(ProcessInfo(pid=pid, name=entry.szExeFile, exe=exe))
            ok = _k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        _k32.CloseHandle(snap)
    return out


def process_path(pid: int) -> str | None:
    return _process_path(pid)


def _endpoint_port(endpoint: str) -> int | None:
    text = (endpoint or "").strip()
    idx = text.rfind(":")
    if idx < 0:
        return None
    try:
        return int(text[idx + 1:])
    except ValueError:
        return None


def port_listeners(ports: Iterable[int] | None = None) -> list[dict]:
    """Listening TCP sockets and bound UDP endpoints with owning PID (netstat -ano)."""
    if os.name != "nt":
        return []
    want = {int(p) for p in ports} if ports is not None else None
    if want is not None and not want:
        return []
    try:
        proc = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=0x08000000,
        )
    except Exception:
        return []
    found: list[dict] = []
    seen: set[tuple[str, int, int]] = set()
    for line in (proc.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].lower()
        if proto not in ("tcp", "udp"):
            continue
        local, foreign = parts[1], parts[2]
        try:
            pid = int(parts[-1])
        except ValueError:
            continue
        port = _endpoint_port(local)
        if port is None:
            continue
        if want is not None and port not in want:
            continue
        if proto == "tcp":
            # Listening sockets have a wildcard foreign endpoint (0.0.0.0:0 / [::]:0).
            if not (foreign.endswith(":0") or (len(parts) >= 5 and parts[3].upper() == "LISTENING")):
                continue
        else:
            if not foreign.endswith(":*"):
                continue
        key = (proto, port, pid)
        if key in seen:
            continue
        seen.add(key)
        found.append({"protocol": proto, "port": port, "pid": pid, "address": local, "exe": _process_path(pid) or ""})
    found.sort(key=lambda x: (x["port"], x["protocol"], x["pid"]))
    return found


def pids_under(directory: str | os.PathLike) -> list[ProcessInfo]:
    """Processes whose executable image lives inside directory (not merely same basename)."""
    target = norm_win_path(directory)
    prefix = target if target.endswith(os.sep) else target + os.sep
    out: list[ProcessInfo] = []
    for proc in list_processes():
        exe_norm = norm_win_path(proc.exe)
        if exe_norm == target or exe_norm.startswith(prefix):
            out.append(proc)
    return out


def is_alive(pid: int) -> bool:
    if os.name != "nt" or pid <= 0:
        return False
    h = _k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return False
    try:
        code = wintypes.DWORD(0)
        if not _k32.GetExitCodeProcess(h, ctypes.byref(code)):
            return False
        return code.value == STILL_ACTIVE
    finally:
        _k32.CloseHandle(h)


def wait_for_exit(pids: list[int], timeout: float) -> list[int]:
    deadline = time.monotonic() + max(0.0, timeout)
    remaining = [p for p in pids]
    while True:
        remaining = [p for p in remaining if is_alive(p)]
        if not remaining or time.monotonic() >= deadline:
            return remaining
        time.sleep(0.1)


def terminate(pid: int, exit_code: int = 1, wait_secs: float = 5.0) -> bool:
    if os.name != "nt" or pid <= 0:
        return False
    h = _k32.OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, False, pid)
    if not h:
        return False
    try:
        ok = bool(_k32.TerminateProcess(h, exit_code))
        if ok:
            _k32.WaitForSingleObject(h, int(wait_secs * 1000))
        return ok
    finally:
        _k32.CloseHandle(h)


def windows_for_pid(pid: int) -> list[dict]:
    """Visible top-level windows owned by pid (title + class)."""
    if os.name != "nt" or pid <= 0:
        return []
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.IsWindowVisible.restype = wintypes.BOOL
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.restype = ctypes.c_int
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.restype = ctypes.c_int
    found: list[dict] = []

    def cb(hwnd, _lparam):
        proc_id = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(proc_id))
        if proc_id.value != pid or not user32.IsWindowVisible(hwnd):
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        title_buf = ctypes.create_unicode_buffer(max(1, length + 1))
        if length:
            user32.GetWindowTextW(hwnd, title_buf, length + 1)
        cls_buf = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(hwnd, cls_buf, 256)
        found.append({"hwnd": int(hwnd), "title": title_buf.value, "class": cls_buf.value})
        return True

    try:
        user32.EnumWindows(WNDENUMPROC(cb), 0)
    except Exception:
        return found
    return found
