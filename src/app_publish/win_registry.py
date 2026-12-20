"""Tiny winreg wrapper. Keys are HKCU/HKLM relative with backslashes."""

from __future__ import annotations

import os
import winreg
from typing import Any

from .errors import AppPublishError

HIVES = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
TYPE_TO_REG = {
    "string": winreg.REG_SZ,
    "expand_string": winreg.REG_EXPAND_SZ,
    "dword": winreg.REG_DWORD,
    "qword": winreg.REG_QWORD,
    "multi_string": winreg.REG_MULTI_SZ,
}
REG_TO_TYPE = {
    winreg.REG_SZ: "string",
    winreg.REG_EXPAND_SZ: "expand_string",
    winreg.REG_DWORD: "dword",
    winreg.REG_QWORD: "qword",
    winreg.REG_MULTI_SZ: "multi_string",
}
ACCESS_READ = winreg.KEY_READ
ACCESS_WRITE = winreg.KEY_WRITE


def _hive(name: str) -> Any:
    try:
        return HIVES[name.upper()]
    except KeyError:
        raise AppPublishError(f"unsupported registry hive: {name}", code="registry_invalid_hive")


def read_value(hive: str, key: str, value: str) -> tuple[Any, str] | None:
    """Return (data, type_name) or None when key/value is missing."""
    try:
        with winreg.OpenKey(_hive(hive), key, 0, ACCESS_READ) as k:
            data, reg_type = winreg.QueryValueEx(k, value)
            return data, REG_TO_TYPE.get(reg_type, str(reg_type))
    except FileNotFoundError:
        return None
    except OSError:
        return None


def value_exists(hive: str, key: str, value: str) -> bool:
    return read_value(hive, key, value) is not None


def key_exists(hive: str, key: str) -> bool:
    try:
        with winreg.OpenKey(_hive(hive), key, 0, ACCESS_READ):
            return True
    except OSError:
        return False


def enum_subkeys(hive: str, key: str) -> list[str]:
    try:
        with winreg.OpenKey(_hive(hive), key, 0, ACCESS_READ) as k:
            names: list[str] = []
            i = 0
            while True:
                try:
                    names.append(winreg.EnumKey(k, i))
                    i += 1
                except OSError:
                    break
            return names
    except OSError:
        return []


def write_value(hive: str, key: str, value: str, data: Any, rtype: str) -> None:
    reg_type = TYPE_TO_REG[rtype]
    try:
        with winreg.CreateKeyEx(_hive(hive), key, 0, ACCESS_WRITE) as k:
            if rtype == "multi_string":
                winreg.SetValueEx(k, value, 0, reg_type, list(data))
            else:
                winreg.SetValueEx(k, value, 0, reg_type, data)
    except PermissionError as exc:
        raise AppPublishError(
            f"access denied writing {hive}\\{key}\\{value or '(Default)'} (elevation required?)",
            code="registry_access_denied",
            details={"hive": hive, "key": key, "value": value},
        ) from exc


def delete_value(hive: str, key: str, value: str) -> bool:
    try:
        with winreg.OpenKey(_hive(hive), key, 0, ACCESS_WRITE) as k:
            winreg.DeleteValue(k, value)
            return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


def delete_tree(hive: str, key: str) -> bool:
    """Recursively delete a key. Returns True when something was deleted."""
    try:
        with winreg.OpenKey(_hive(hive), key, 0, winreg.KEY_ALL_ACCESS) as k:
            # enumerate subkeys, delete from the bottom up
            subkeys: list[str] = []
            i = 0
            while True:
                try:
                    subkeys.append(winreg.EnumKey(k, i))
                    i += 1
                except OSError:
                    break
        for sub in subkeys:
            delete_tree(hive, key + "\\" + sub)
        try:
            winreg.DeleteKey(_hive(hive), key)
            return True
        except FileNotFoundError:
            return False
    except FileNotFoundError:
        return False
    except OSError as exc:
        if isinstance(exc, PermissionError):
            raise AppPublishError(
                f"access denied deleting {hive}\\{key} (elevation required?)",
                code="registry_access_denied",
                details={"hive": hive, "key": key},
            ) from exc
        return False


def prune_if_empty(hive: str, key: str) -> bool:
    try:
        with winreg.OpenKey(_hive(hive), key, 0, ACCESS_READ) as k:
            subkeys, values, _ = winreg.QueryInfoKey(k)
            if subkeys or values:
                return False
    except OSError:
        return False
    try:
        winreg.DeleteKey(_hive(hive), key)
        return True
    except OSError:
        return False


def get_path_entries(hive: str, key: str) -> tuple[list[str], str]:
    """Read a PATH-like value, returning entries and the registry type name."""
    got = read_value(hive, key, "Path")
    if not got:
        return [], "expand_string"
    data, rtype = got
    if isinstance(data, str):
        return [p for p in data.split(";") if p.strip()], rtype
    return [], rtype


def set_path_entries(hive: str, key: str, entries: list[str], rtype: str = "expand_string") -> None:
    if rtype not in ("string", "expand_string"):
        rtype = "expand_string"
    write_value(hive, key, "Path", ";".join(entries), rtype)
