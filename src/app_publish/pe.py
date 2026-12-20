"""Minimal PE header/resource reader and Win32 version-resource reader (stdlib only)."""

from __future__ import annotations

import ctypes
import os
import struct
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path

RT_ICON = 3
RT_GROUP_ICON = 14
RT_VERSION = 16

SUBSYSTEM_NAMES = {2: "gui", 3: "console"}
ARCH_NAMES = {0x8664: "x64", 0x014C: "x86", 0xAA64: "arm64", 0x01C0: "arm"}


@dataclass
class PeInfo:
    path: str
    is_pe: bool = True
    is_64: bool = False
    machine: int = 0
    arch: str = "unknown"
    subsystem: int = 0
    subsystem_kind: str = "unknown"
    has_icon_group: bool = False
    icon_sizes: list[int] = field(default_factory=list)
    icon_resource_count: int = 0
    has_version_info: bool = False
    version_strings: dict[str, str] = field(default_factory=dict)
    file_version: str | None = None
    product_version: str | None = None


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _parse_resources(data: bytes, base: int, resource_rva: int, sections: list[tuple[int, int, int, int]]) -> dict[int, list[tuple[int, bytes]]]:
    def rva_to_off(rva: int) -> int | None:
        for virt_size, virt_addr, raw_size, raw_ptr in sections:
            span = max(virt_size, raw_size)
            if virt_addr <= rva < virt_addr + span:
                return raw_ptr + (rva - virt_addr)
        return None

    root_off = rva_to_off(resource_rva)
    if root_off is None:
        return {}
    base = root_off  # resource directory offsets are relative to the resource table start

    result: dict[int, list[tuple[int, bytes]]] = {}

    def walk(dir_off: int, depth: int, path: list[int]) -> None:
        if dir_off < 0 or dir_off + 16 > len(data) or depth > 4:
            return
        named = _u16(data, dir_off + 12)
        ids = _u16(data, dir_off + 14)
        count = named + ids
        for i in range(count):
            entry_off = dir_off + 16 + i * 8
            if entry_off + 8 > len(data):
                return
            name_or_id = _u32(data, entry_off)
            offset = _u32(data, entry_off + 4)
            if name_or_id & 0x80000000:
                # named entry at depth 0 (resource type names); skip
                continue
            child_id = name_or_id & 0x7FFFFFFF
            if offset & 0x80000000:
                walk(base + (offset & 0x7FFFFFFF), depth + 1, path + [child_id])
            else:
                data_entry_off = base + offset
                if data_entry_off + 16 > len(data):
                    continue
                rva = _u32(data, data_entry_off)
                size = _u32(data, data_entry_off + 4)
                file_off = rva_to_off(rva)
                if depth == 2 and file_off is not None and file_off + size <= len(data):
                    rtype = path[0]
                    result.setdefault(rtype, []).append((path[1] if len(path) > 1 else 0, data[file_off : file_off + size]))

    walk(root_off, 0, [])
    return result


def _parse_group_icons(resources: dict[int, list[tuple[int, bytes]]]) -> list[int]:
    sizes: list[int] = []
    for _name_id, blob in resources.get(RT_GROUP_ICON, []):
        if len(blob) < 6:
            continue
        reserved, rtype, count = struct.unpack_from("<HHH", blob, 0)
        if rtype != 1:
            continue
        for i in range(count):
            off = 6 + i * 14
            if off + 14 > len(blob):
                break
            width = blob[off]
            height = blob[off + 1]
            sizes.append(256 if width == 0 else width)
    return sorted(set(sizes))


class _VS_FIXEDFILEINFO(ctypes.Structure):
    _fields_ = [
        ("dwSignature", wintypes.DWORD),
        ("dwStrucVersion", wintypes.DWORD),
        ("dwFileVersionMS", wintypes.DWORD),
        ("dwFileVersionLS", wintypes.DWORD),
        ("dwProductVersionMS", wintypes.DWORD),
        ("dwProductVersionLS", wintypes.DWORD),
        ("dwFileFlagsMask", wintypes.DWORD),
        ("dwFileFlags", wintypes.DWORD),
        ("dwFileOS", wintypes.DWORD),
        ("dwFileType", wintypes.DWORD),
        ("dwFileSubtype", wintypes.DWORD),
        ("dwFileDateMS", wintypes.DWORD),
        ("dwFileDateLS", wintypes.DWORD),
    ]


def _quad(ms: int, ls: int) -> str:
    return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"


def read_version_info(path: str | os.PathLike) -> dict:
    """Read Win32 version strings + fixed numeric version via version.dll."""
    if os.name != "nt":
        return {}
    try:
        ver = ctypes.WinDLL("version", use_last_error=True)
        ver.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        ver.GetFileVersionInfoSizeW.restype = wintypes.DWORD
        ver.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
        ver.GetFileVersionInfoW.restype = wintypes.BOOL
        ver.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT)]
        ver.VerQueryValueW.restype = wintypes.BOOL
    except Exception:
        return {}
    p = str(Path(path).resolve())
    handle = wintypes.DWORD(0)
    size = ver.GetFileVersionInfoSizeW(p, ctypes.byref(handle))
    if not size:
        return {}
    buf = ctypes.create_string_buffer(size)
    if not ver.GetFileVersionInfoW(p, 0, size, buf):
        return {}

    def query(sub: str):
        ptr = ctypes.c_void_p()
        length = wintypes.UINT()
        if not ver.VerQueryValueW(buf, sub, ctypes.byref(ptr), ctypes.byref(length)):
            return None
        return ptr.value, length.value

    out: dict = {"strings": {}, "fixed_file_version": None, "fixed_product_version": None}
    fixed = query("\\")
    if fixed:
        ptr, length = fixed
        if ptr and length >= ctypes.sizeof(_VS_FIXEDFILEINFO):
            info = _VS_FIXEDFILEINFO.from_buffer_copy(ctypes.string_at(ptr, ctypes.sizeof(_VS_FIXEDFILEINFO)))
            if info.dwSignature == 0xFEEF04BD:
                out["fixed_file_version"] = _quad(info.dwFileVersionMS, info.dwFileVersionLS)
                out["fixed_product_version"] = _quad(info.dwProductVersionMS, info.dwProductVersionLS)
    translations: list[str] = []
    tr = query("\\VarFileInfo\\Translation")
    if tr:
        ptr, length = tr
        if ptr and length >= 4:
            raw = ctypes.string_at(ptr, length)
            count = len(raw) // 4
            for i in range(min(count, 16)):
                lang, cp = struct.unpack_from("<HH", raw, i * 4)
                translations.append(f"{lang:04x}{cp:04x}")
    seen: set[str] = set()
    for langcp in translations + ["040904b0", "040904e4", "04090409", "040704b0", "000004b0"]:
        if langcp in seen:
            continue
        seen.add(langcp)
        got_any = False
        for key in ("ProductName", "FileDescription", "FileVersion", "ProductVersion", "CompanyName", "OriginalFilename", "InternalName", "LegalCopyright"):
            res = query(f"\\StringFileInfo\\{langcp}\\{key}")
            if res:
                ptr, length = res
                if ptr:
                    text = ctypes.wstring_at(ptr, max(1, length)).rstrip("\x00")
                    if text:
                        out["strings"][key] = text
                        got_any = True
        if got_any:
            break
    strings = out["strings"]
    out["file_version"] = strings.get("FileVersion") or out["fixed_file_version"]
    out["product_version"] = strings.get("ProductVersion") or out["fixed_product_version"]
    return out


def parse_pe(path: str | os.PathLike) -> PeInfo | None:
    """Parse PE headers/resources. Returns None when the file is not a PE image."""
    p = Path(path)
    try:
        data = p.read_bytes()
    except OSError:
        return None
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    try:
        e_lfanew = _u32(data, 0x3C)
        if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            return None
        coff = e_lfanew + 4
        machine = _u16(data, coff)
        num_sections = _u16(data, coff + 2)
        size_opt = _u16(data, coff + 16)
        opt = coff + 20
        magic = _u16(data, opt)
        is_64 = magic == 0x20B
        if magic not in (0x10B, 0x20B):
            info = PeInfo(path=str(p), is_pe=True, machine=machine, arch=ARCH_NAMES.get(machine, "unknown"))
            return info
        subsystem = _u16(data, opt + 68)
        dd_off = opt + (112 if is_64 else 96)
        num_rva = _u32(data, dd_off - 4)
        resource_rva = _u32(data, dd_off + 2 * 8) if num_rva > 2 else 0
        sections: list[tuple[int, int, int, int]] = []
        sec_off = opt + size_opt
        for i in range(num_sections):
            off = sec_off + i * 40
            if off + 40 > len(data):
                break
            virt_size = _u32(data, off + 8)
            virt_addr = _u32(data, off + 12)
            raw_size = _u32(data, off + 16)
            raw_ptr = _u32(data, off + 20)
            sections.append((virt_size, virt_addr, raw_size, raw_ptr))
        info = PeInfo(
            path=str(p),
            is_pe=True,
            is_64=is_64,
            machine=machine,
            arch=ARCH_NAMES.get(machine, "unknown"),
            subsystem=subsystem,
            subsystem_kind=SUBSYSTEM_NAMES.get(subsystem, "other"),
        )
        if resource_rva:
            resources = _parse_resources(data, 0, resource_rva, sections)
            info.icon_resource_count = len(resources.get(RT_ICON, []))
            info.icon_sizes = _parse_group_icons(resources)
            info.has_icon_group = bool(resources.get(RT_GROUP_ICON))
            info.has_version_info = bool(resources.get(RT_VERSION))
        if info.has_version_info:
            ver = read_version_info(p)
            if ver:
                info.version_strings = ver.get("strings", {})
                fv = ver.get("fixed_file_version")
                pv = ver.get("fixed_product_version")
                info.file_version = info.version_strings.get("FileVersion") or fv
                info.product_version = info.version_strings.get("ProductVersion") or pv
                # numeric fixed strings retained for normalization
                info.version_strings.setdefault("_fixed_file_version", fv or "")
                info.version_strings.setdefault("_fixed_product_version", pv or "")
                if not info.has_version_info and fv:
                    info.has_version_info = True
        return info
    except (struct.error, IndexError, ValueError, OSError):
        return None


def is_pe_file(path: str | os.PathLike) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(0x40)
        if len(head) < 0x40 or head[:2] != b"MZ":
            return False
        e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        with open(path, "rb") as fh:
            fh.seek(e_lfanew)
            return fh.read(4) == b"PE\x00\x00"
    except OSError:
        return False
