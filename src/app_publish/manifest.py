"""Declarative publish.toml manifest: loading, validation, payload expansion."""

from __future__ import annotations

import fnmatch
import glob
import hashlib
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import ManifestError
from .util import TOKEN_RE, normalize_rel, normalize_rel_dest, sha256_file

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
HASH_RE = re.compile(r"^[0-9a-fA-F]{64}$")
BAD_NAME_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
TOKENS = {"appdir", "appdata", "localappdata", "documents", "userprofile", "programfiles", "exe", "app_id", "version", "name", "publisher", "state_dir"}
KINDS = {"gui", "tray", "cli"}
CONSOLES = {"auto", "hybrid", "require-gui", "require-console"}
ARCHES = {"x64", "x86", "arm64"}
HOOK_EVENTS = {"post_install", "pre_update", "pre_uninstall", "post_uninstall"}
REG_TYPES = {"string", "expand_string", "dword", "qword", "multi_string"}
PROFILES = {"private", "domain", "public", "any"}


def _err(msg: str, code: str = "manifest_invalid", **details: Any) -> ManifestError:
    return ManifestError(msg, code=code, details=details or None)


def _hash(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _expect_table(value: Any, where: str) -> dict:
    if not isinstance(value, dict):
        raise _err(f"{where} must be a table")
    return value


def _check_keys(table: dict, allowed: set[str], where: str) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise _err(
            f"unknown key(s) in {where}: {', '.join(unknown)}",
            code="manifest_unknown_key",
            unknown=unknown,
            allowed=sorted(allowed),
        )


def _as_str(value: Any, where: str, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str):
        raise _err(f"{where} must be a string")
    if not allow_empty and not value.strip():
        raise _err(f"{where} must not be empty")
    return value


def _as_bool(value: Any, where: str) -> bool:
    if not isinstance(value, bool):
        raise _err(f"{where} must be true or false")
    return value


def _as_int(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _err(f"{where} must be an integer")
    return value


def _str_list(value: Any, where: str) -> list[str]:
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise _err(f"{where} must be a string or a list of strings")
    return list(value)


def _validate_tokens(text: str, where: str) -> None:
    for m in TOKEN_RE.finditer(text):
        if m.group(1) not in TOKENS:
            raise _err(f"{where} uses unknown token {{{m.group(1)}}}", code="manifest_unknown_token", token=m.group(1))


@dataclass(frozen=True)
class PayloadSpec:
    source: str
    dest: str | None = None
    exclude: tuple[str, ...] = ()
    include_pdb: bool = False
    sha256: str | None = None


@dataclass(frozen=True)
class PayloadFile:
    dest: str
    source: Path
    size: int
    sha256: str
    expected_sha256: str | None = None


@dataclass(frozen=True)
class FirewallRuleSpec:
    name: str
    direction: str = "inbound"
    action: str = "allow"
    protocol: str = "tcp"
    ports: tuple[int, ...] = ()
    profile: str = "private"
    description: str = ""
    display_name: str = ""


@dataclass(frozen=True)
class RegistryEntrySpec:
    hive: str
    key: str
    value: str
    type: str
    data: Any


@dataclass(frozen=True)
class HookSpec:
    on: str
    run: tuple[str, ...]
    elevated: bool = False
    timeout_secs: int = 120


@dataclass(frozen=True)
class VerifySpec:
    smoke_args: tuple[str, ...] | None = None
    smoke_timeout_ms: int = 5000
    expect_exit: bool = False
    smoke_window_title: str | None = None


@dataclass(frozen=True)
class WindowsSpec:
    scope: str = "user"
    start_menu: bool | None = None
    start_menu_name: str | None = None
    desktop_shortcut: bool = False
    aumid: str | None = None
    shortcut_icon: str | None = None
    shortcut_icon_index: int = 0
    shortcut_args: tuple[str, ...] = ()
    startup: bool = False
    add_to_path: bool = False
    console: str = "auto"
    arch: str | None = None


@dataclass
class Manifest:
    path: Path
    source_root: Path
    sha256: str
    schema: int
    id: str
    name: str
    publisher: str
    description: str
    homepage: str
    license: str
    kind: str
    version: str | None
    launch: list[str]
    working_dir: str
    icon: str | None
    quit_args: tuple[str, ...] | None
    quit_timeout_secs: float
    data_dirs: list[str]
    build: list[str] | None
    payloads: list[PayloadSpec]
    windows: WindowsSpec
    firewall: list[FirewallRuleSpec]
    registry: list[RegistryEntrySpec]
    hooks: list[HookSpec]
    verify: VerifySpec
    raw: dict = field(repr=False, default_factory=dict)

    @property
    def exe_rel(self) -> str:
        return normalize_rel(self.launch[0])

    @property
    def start_menu_enabled(self) -> bool:
        if self.windows.start_menu is not None:
            return self.windows.start_menu
        return self.kind in ("gui", "tray")

    @property
    def shortcut_icon_rel(self) -> str:
        return normalize_rel(self.windows.shortcut_icon or self.launch[0])

    @property
    def aumid(self) -> str:
        return self.windows.aumid or self.id

    @property
    def start_menu_name(self) -> str:
        return self.windows.start_menu_name or self.name


def find_manifest(explicit: str | os.PathLike | None) -> Path:
    if explicit:
        p = Path(explicit).expanduser()
        if not p.is_file():
            raise _err(f"manifest not found: {p}", code="manifest_not_found", path=str(p))
        return p.resolve()
    cwd = Path.cwd()
    for name in ("publish.toml", "app-publish.toml"):
        p = cwd / name
        if p.is_file():
            return p.resolve()
    raise _err(
        "no publish.toml in the current directory (pass --manifest PATH)",
        code="manifest_not_found",
        cwd=str(cwd),
        hints=["Create a publish.toml manifest or pass --manifest <path>."],
    )


def load_manifest(path: str | os.PathLike) -> Manifest:
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise _err(f"manifest not found: {p}", code="manifest_not_found", path=str(p))
    raw_bytes = p.read_bytes()
    try:
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise _err(f"manifest is not UTF-8: {exc}", code="manifest_parse_error") from exc
    except tomllib.TOMLDecodeError as exc:
        raise _err(f"TOML parse error: {exc}", code="manifest_parse_error") from exc

    _check_keys(data, {"schema", "app", "source", "payload", "windows", "hooks", "verify"}, "top level")
    schema = _as_int(data.get("schema", 1), "schema")
    if schema != 1:
        raise _err(f"unsupported manifest schema {schema} (this tool supports schema = 1)", code="manifest_schema")

    app = _expect_table(data.get("app"), "[app]")
    _check_keys(
        app,
        {"id", "name", "version", "publisher", "description", "homepage", "license", "kind", "launch", "working_dir", "icon", "quit", "data_dirs"},
        "[app]",
    )
    app_id = _as_str(app.get("id"), "app.id", allow_empty=False).strip()
    if not ID_RE.match(app_id):
        raise _err("app.id must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}", code="manifest_invalid_id")
    name = _as_str(app.get("name"), "app.name", allow_empty=False).strip()
    if len(name) > 80 or BAD_NAME_RE.search(name) or name.endswith((" ", ".")):
        raise _err(f"app.name is not a safe Windows name: {name!r}", code="manifest_invalid_name")
    publisher = _as_str(app.get("publisher", name), "app.publisher").strip() or name
    description = _as_str(app.get("description", ""), "app.description").strip()
    homepage = _as_str(app.get("homepage", ""), "app.homepage").strip()
    license_ = _as_str(app.get("license", ""), "app.license").strip()
    kind = _as_str(app.get("kind", "gui"), "app.kind").strip().lower()
    if kind not in KINDS:
        raise _err(f"app.kind must be one of {sorted(KINDS)}", code="manifest_invalid_kind")
    version_raw = app.get("version")
    version: str | None = None
    if version_raw is not None:
        version = _as_str(version_raw, "app.version").strip() or None
        if version is not None and not re.match(r"^[0-9A-Za-z][0-9A-Za-z.+_-]*$", version):
            raise _err(f"app.version has unexpected characters: {version!r}", code="manifest_invalid_version")

    launch_raw = app.get("launch")
    if launch_raw is None:
        raise _err("app.launch is required (e.g. launch = \"mftree.exe\")")
    launch = _str_list(launch_raw, "app.launch")
    if not launch or not launch[0].strip():
        raise _err("app.launch must name an executable/launcher")
    launch[0] = normalize_rel(launch[0])

    working_dir = _as_str(app.get("working_dir", "{appdir}"), "app.working_dir")
    _validate_tokens(working_dir, "app.working_dir")

    icon_raw = app.get("icon")
    icon: str | None = None
    if icon_raw is not None:
        icon = normalize_rel(_as_str(icon_raw, "app.icon", allow_empty=False))

    quit_args: tuple[str, ...] | None = None
    quit_timeout: float = 8.0
    if "quit" in app:
        q = app["quit"]
        if isinstance(q, dict):
            _check_keys(q, {"args", "timeout_secs"}, "[app.quit]")
            if "args" not in q:
                raise _err("[app.quit] needs args = [...]")
            quit_args = tuple(_str_list(q["args"], "app.quit.args"))
            if "timeout_secs" in q:
                t = q["timeout_secs"]
                if isinstance(t, bool) or not isinstance(t, (int, float)) or t <= 0 or t > 120:
                    raise _err("app.quit.timeout_secs must be a number in (0, 120]")
                quit_timeout = float(t)
        else:
            quit_args = tuple(_str_list(q, "app.quit"))
        if not quit_args:
            raise _err("app.quit must not be empty")

    data_dirs: list[str] = []
    if "data_dirs" in app:
        dd = app["data_dirs"]
        if not isinstance(dd, list) or not all(isinstance(x, str) for x in dd):
            raise _err("app.data_dirs must be a list of strings")
        for d in dd:
            _validate_tokens(d, "app.data_dirs")
        data_dirs = list(dd)

    source = data.get("source", {})
    source = _expect_table(source, "[source]")
    _check_keys(source, {"root", "build"}, "[source]")
    root_rel = _as_str(source.get("root", "."), "source.root")
    source_root = (p.parent / root_rel).resolve()
    if not source_root.is_dir():
        raise _err(f"source root does not exist: {source_root}", code="manifest_source_root")
    build: list[str] | None = None
    if "build" in source:
        build = _str_list(source["build"], "source.build")
        if not build or not build[0]:
            raise _err("[source] build command must not be empty")

    payloads = _parse_payloads(data.get("payload"))
    windows_data = _expect_table(data.get("windows", {}), "[windows]")
    windows = _parse_windows(windows_data)
    firewall = _parse_firewall(windows_data.get("firewall", []), app_id)
    registry = _parse_registry(windows_data.get("registry", []))
    hooks = _parse_hooks(data.get("hooks", []))
    verify = _parse_verify(data.get("verify", {}))

    if not payloads:
        raise _err("payload must declare at least one file or directory")

    return Manifest(
        path=p,
        source_root=source_root,
        sha256=_hash(raw_bytes),
        schema=schema,
        id=app_id,
        name=name,
        publisher=publisher,
        description=description,
        homepage=homepage,
        license=license_,
        kind=kind,
        version=version,
        launch=launch,
        working_dir=working_dir,
        icon=icon,
        quit_args=quit_args,
        quit_timeout_secs=quit_timeout,
        data_dirs=data_dirs,
        build=build,
        payloads=payloads,
        windows=windows,
        firewall=firewall,
        registry=registry,
        hooks=hooks,
        verify=verify,
        raw=data,
    )


def _parse_payloads(value: Any) -> list[PayloadSpec]:
    if value is None:
        raise _err("payload is required ([[payload]] entries)")
    if not isinstance(value, list):
        raise _err("payload must be a list of entries")
    out: list[PayloadSpec] = []
    for i, item in enumerate(value):
        where = f"payload[{i}]"
        if isinstance(item, str):
            out.append(PayloadSpec(source=item))
            continue
        if not isinstance(item, dict):
            raise _err(f"{where} must be a path or a table with 'from'")
        _check_keys(item, {"from", "to", "exclude", "include_pdb", "sha256"}, where)
        src = _as_str(item.get("from"), f"{where}.from", allow_empty=False)
        if "to" in item:
            dest = _as_str(item.get("to"), f"{where}.to")
            if dest.strip() in ("", ".", "./"):
                dest = "."
            else:
                dest = normalize_rel_dest(dest, allow_dir_marker=dest.endswith("/"))
        else:
            dest = None
        exclude: tuple[str, ...] = ()
        if "exclude" in item:
            exclude = tuple(_str_list(item["exclude"], f"{where}.exclude"))
        include_pdb = _as_bool(item.get("include_pdb", False), f"{where}.include_pdb")
        sha = item.get("sha256")
        if sha is not None:
            sha = _as_str(sha, f"{where}.sha256", allow_empty=False).strip().lower()
            if not HASH_RE.match(sha):
                raise _err(f"{where}.sha256 must be a 64-character hex digest")
        out.append(PayloadSpec(source=src, dest=dest, exclude=exclude, include_pdb=include_pdb, sha256=sha))
    return out


def _parse_windows(table: dict) -> WindowsSpec:
    allowed = {"scope", "start_menu", "start_menu_name", "desktop_shortcut", "aumid", "shortcut_icon", "shortcut_icon_index", "shortcut_args", "startup", "add_to_path", "console", "arch", "firewall", "registry"}
    _check_keys(table, allowed, "[windows]")
    scope = _as_str(table.get("scope", "user"), "windows.scope").strip().lower()
    if scope not in {"user", "machine"}:
        raise _err("windows.scope must be 'user' or 'machine'")
    start_menu = table.get("start_menu")
    if start_menu is not None:
        start_menu = _as_bool(start_menu, "windows.start_menu")
    start_menu_name = table.get("start_menu_name")
    if start_menu_name is not None:
        start_menu_name = _as_str(start_menu_name, "windows.start_menu_name", allow_empty=False).strip()
        if len(start_menu_name) > 80 or BAD_NAME_RE.search(start_menu_name) or start_menu_name.endswith((" ", ".")):
            raise _err(f"windows.start_menu_name is not a safe Windows name: {start_menu_name!r}")
    desktop_shortcut = _as_bool(table.get("desktop_shortcut", False), "windows.desktop_shortcut")
    aumid = table.get("aumid")
    if aumid is not None:
        aumid = _as_str(aumid, "windows.aumid", allow_empty=False).strip()
    shortcut_icon = table.get("shortcut_icon")
    if shortcut_icon is not None:
        shortcut_icon = normalize_rel_dest(_as_str(shortcut_icon, "windows.shortcut_icon", allow_empty=False), allow_dir_marker=False)
    shortcut_icon_index = _as_int(table.get("shortcut_icon_index", 0), "windows.shortcut_icon_index")
    if shortcut_icon_index < 0:
        raise _err("windows.shortcut_icon_index must be >= 0")
    shortcut_args: tuple[str, ...] = ()
    if "shortcut_args" in table:
        shortcut_args = tuple(_str_list(table["shortcut_args"], "windows.shortcut_args"))
    startup = _as_bool(table.get("startup", False), "windows.startup")
    add_to_path = _as_bool(table.get("add_to_path", False), "windows.add_to_path")
    console = _as_str(table.get("console", "auto"), "windows.console").strip().lower()
    if console not in CONSOLES:
        raise _err(f"windows.console must be one of {sorted(CONSOLES)}")
    arch = table.get("arch")
    if arch is not None:
        arch = _as_str(arch, "windows.arch").strip().lower()
        if arch not in ARCHES:
            raise _err(f"windows.arch must be one of {sorted(ARCHES)}")
    return WindowsSpec(
        scope=scope,
        start_menu=start_menu,
        start_menu_name=start_menu_name,
        desktop_shortcut=desktop_shortcut,
        aumid=aumid,
        shortcut_icon=shortcut_icon,
        shortcut_icon_index=shortcut_icon_index,
        shortcut_args=shortcut_args,
        startup=startup,
        add_to_path=add_to_path,
        console=console,
        arch=arch,
    )


def _parse_firewall(value: Any, app_id: str) -> list[FirewallRuleSpec]:
    if not isinstance(value, list):
        raise _err("windows.firewall must be an array of tables")
    out: list[FirewallRuleSpec] = []
    seen: set[str] = set()
    for i, item in enumerate(value):
        where = f"windows.firewall[{i}]"
        if not isinstance(item, dict):
            raise _err(f"{where} must be a table")
        _check_keys(item, {"name", "direction", "action", "protocol", "ports", "profile", "description", "display_name"}, where)
        direction = _as_str(item.get("direction", "inbound"), f"{where}.direction").strip().lower()
        if direction not in {"inbound", "outbound"}:
            raise _err(f"{where}.direction must be inbound or outbound")
        action = _as_str(item.get("action", "allow"), f"{where}.action").strip().lower()
        if action != "allow":
            raise _err(f"{where}.action must be 'allow' (blocking rules are never created by this tool)")
        protocol = _as_str(item.get("protocol", "tcp"), f"{where}.protocol").strip().lower()
        if protocol not in {"tcp", "udp"}:
            raise _err(f"{where}.protocol must be tcp or udp")
        ports_raw = item.get("ports")
        if ports_raw is None:
            raise _err(f"{where}.ports is required for {protocol}")
        if isinstance(ports_raw, int) and not isinstance(ports_raw, bool):
            ports_raw = [ports_raw]
        if not isinstance(ports_raw, list) or not ports_raw:
            raise _err(f"{where}.ports must be a non-empty list of ports")
        ports: list[int] = []
        for p in ports_raw:
            if isinstance(p, bool) or not isinstance(p, int) or not (1 <= p <= 65535):
                raise _err(f"{where}.ports entries must be integers 1..65535")
            if p not in ports:
                ports.append(p)
        profile = _as_str(item.get("profile", "private"), f"{where}.profile").strip().lower()
        if profile not in PROFILES:
            raise _err(f"{where}.profile must be one of {sorted(PROFILES)}")
        description = _as_str(item.get("description", ""), f"{where}.description").strip()
        display_name = _as_str(item.get("display_name", ""), f"{where}.display_name").strip()
        if len(display_name) > 120:
            raise _err(f"{where}.display_name must be at most 120 characters")
        base = _as_str(item.get("name", f"{app_id}-{protocol}-{'-'.join(str(p) for p in ports)}-{direction}"), f"{where}.name", allow_empty=False).strip()
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$", base):
            raise _err(f"{where}.name has unexpected characters: {base!r}")
        if base in seen:
            raise _err(f"{where}.name is duplicated: {base}")
        seen.add(base)
        out.append(FirewallRuleSpec(name=base, direction=direction, action=action, protocol=protocol, ports=tuple(ports), profile=profile, description=description or f"{app_id} {protocol} {','.join(str(p) for p in ports)}", display_name=display_name or base))
    return out


def _parse_registry(value: Any) -> list[RegistryEntrySpec]:
    if not isinstance(value, list):
        raise _err("windows.registry must be an array of tables")
    out: list[RegistryEntrySpec] = []
    for i, item in enumerate(value):
        where = f"windows.registry[{i}]"
        if not isinstance(item, dict):
            raise _err(f"{where} must be a table")
        _check_keys(item, {"hive", "key", "value", "type", "data"}, where)
        hive = _as_str(item.get("hive", "HKCU"), f"{where}.hive").strip().upper()
        if hive not in {"HKCU", "HKLM"}:
            raise _err(f"{where}.hive must be HKCU or HKLM")
        key = _as_str(item.get("key"), f"{where}.key", allow_empty=False).strip().replace("/", "\\").strip("\\")
        if not key:
            raise _err(f"{where}.key is required")
        value = item.get("value", "")
        if value is None:
            value = ""
        value = _as_str(value, f"{where}.value")
        if value == "(Default)":
            value = ""
        rtype = _as_str(item.get("type", "string"), f"{where}.type").strip().lower()
        if rtype not in REG_TYPES:
            raise _err(f"{where}.type must be one of {sorted(REG_TYPES)}")
        if "data" not in item:
            raise _err(f"{where}.data is required")
        data = item["data"]
        if rtype in {"string", "expand_string"}:
            if not isinstance(data, str):
                raise _err(f"{where}.data must be a string for type {rtype}")
            _validate_tokens(data, f"{where}.data")
        elif rtype in {"dword", "qword"}:
            data = _as_int(data, f"{where}.data")
            if rtype == "dword" and not (0 <= data <= 0xFFFFFFFF):
                raise _err(f"{where}.data out of DWORD range")
            if rtype == "qword" and not (0 <= data <= 0xFFFFFFFFFFFFFFFF):
                raise _err(f"{where}.data out of QWORD range")
        else:
            if not isinstance(data, list) or not all(isinstance(x, str) for x in data):
                raise _err(f"{where}.data must be a list of strings for multi_string")
            for s in data:
                _validate_tokens(s, f"{where}.data")
            data = list(data)
        out.append(RegistryEntrySpec(hive=hive, key=key, value=value, type=rtype, data=data))
    return out


def _parse_hooks(value: Any) -> list[HookSpec]:
    if not isinstance(value, list):
        raise _err("hooks must be an array of tables")
    out: list[HookSpec] = []
    for i, item in enumerate(value):
        where = f"hooks[{i}]"
        if not isinstance(item, dict):
            raise _err(f"{where} must be a table")
        _check_keys(item, {"on", "run", "elevated", "timeout_secs"}, where)
        on = _as_str(item.get("on"), f"{where}.on", allow_empty=False).strip()
        if on not in HOOK_EVENTS:
            raise _err(f"{where}.on must be one of {sorted(HOOK_EVENTS)}")
        if "run" not in item:
            raise _err(f"{where}.run is required")
        run = _str_list(item["run"], f"{where}.run")
        if not run or not run[0]:
            raise _err(f"{where}.run must not be empty")
        for part in run:
            _validate_tokens(part, f"{where}.run")
        elevated = _as_bool(item.get("elevated", False), f"{where}.elevated")
        timeout_secs = _as_int(item.get("timeout_secs", 120), f"{where}.timeout_secs")
        if timeout_secs <= 0 or timeout_secs > 3600:
            raise _err(f"{where}.timeout_secs must be in 1..3600")
        out.append(HookSpec(on=on, run=tuple(run), elevated=elevated, timeout_secs=timeout_secs))
    return out


def _parse_verify(value: Any) -> VerifySpec:
    table = _expect_table(value, "[verify]")
    _check_keys(table, {"smoke_args", "smoke_timeout_ms", "expect_exit", "smoke_window_title"}, "[verify]")
    smoke_args: tuple[str, ...] | None = None
    if "smoke_args" in table:
        smoke_args = tuple(_str_list(table["smoke_args"], "verify.smoke_args"))
    timeout = _as_int(table.get("smoke_timeout_ms", 5000), "verify.smoke_timeout_ms")
    if not (100 <= timeout <= 300000):
        raise _err("verify.smoke_timeout_ms must be in 100..300000")
    expect_exit = _as_bool(table.get("expect_exit", False), "verify.expect_exit")
    window_title = table.get("smoke_window_title")
    if window_title is not None:
        window_title = _as_str(window_title, "verify.smoke_window_title", allow_empty=False).strip()
    return VerifySpec(smoke_args=smoke_args, smoke_timeout_ms=timeout, expect_exit=expect_exit, smoke_window_title=window_title)


def _matches_exclude(rel: str, patterns: tuple[str, ...]) -> bool:
    name = rel.rsplit("/", 1)[-1]
    for raw in patterns:
        pat = raw.replace("\\", "/").lstrip("./")
        if not pat:
            continue
        if fnmatch.fnmatch(rel.lower(), pat.lower()):
            return True
        if "/" not in pat and fnmatch.fnmatch(name.lower(), pat.lower()):
            return True
    return False


def expand_payload(manifest: Manifest) -> list[PayloadFile]:
    """Expand manifest payload entries to a deduplicated sorted file list."""
    root = manifest.source_root.resolve()
    files: dict[str, PayloadFile] = {}

    def add(dest: str, src: Path, spec: PayloadSpec) -> None:
        dest_norm = normalize_rel_dest(dest, allow_dir_marker=False)
        if dest_norm.lower() == ".app-publish.json":
            raise _err("payload must not write the reserved file .app-publish.json", code="payload_reserved_name", dest=dest_norm)
        if dest_norm in files:
            raise _err(
                f"two payload entries install the same destination: {dest_norm}",
                code="payload_duplicate",
                dest=dest_norm,
                sources=[str(files[dest_norm].source), str(src)],
            )
        size = src.stat().st_size
        digest = sha256_file(src)
        expected = spec.sha256
        if expected is not None and digest.lower() != expected.lower():
            raise _err(
                f"payload hash mismatch for {spec.source}: expected {expected}, got {digest}",
                code="payload_hash_mismatch",
                source=str(src),
                expected=expected,
                actual=digest,
            )
        files[dest_norm] = PayloadFile(dest=dest_norm, source=src, size=size, sha256=digest, expected_sha256=expected)

    for spec in manifest.payloads:
        raw_source = spec.source.replace("\\", "/")
        if raw_source.startswith("/") or re.match(r"^[A-Za-z]:", raw_source) or ".." in raw_source.split("/"):
            raise _err(f"payload source must be relative to the source root and contain no '..': {spec.source!r}", code="payload_invalid_source")
        is_glob = any(ch in raw_source for ch in "*?[")
        if is_glob:
            parts = raw_source.split("/")
            base_parts: list[str] = []
            for part in parts:
                if any(ch in part for ch in "*?["):
                    break
                base_parts.append(part)
            base = (root / Path(*base_parts)).resolve() if base_parts else root
            try:
                base.relative_to(root)
            except ValueError:
                raise _err(f"payload glob escapes the source root: {spec.source!r}")
            matches = [Path(m) for m in glob.glob(str(root / Path(*raw_source.split("/"))), recursive=True)]
            if not matches:
                raise _err(f"payload glob matched no files: {spec.source!r}", code="payload_missing", source=spec.source)
            excludes = tuple(spec.exclude) + (() if spec.include_pdb else ("*.pdb",))
            for match in sorted(matches):
                if not match.is_file():
                    continue
                match_res = match.resolve()
                try:
                    rel = match_res.relative_to(base).as_posix()
                except ValueError:
                    raise _err(f"payload glob resolved outside its base: {spec.source!r}")
                if _matches_exclude(rel, excludes):
                    continue
                dest_prefix = "" if spec.dest in (None, ".", "./") else spec.dest.rstrip("/")
                add(f"{dest_prefix}/{rel}" if dest_prefix else rel, match_res, spec)
            continue
        src = (root / Path(*raw_source.split("/"))).resolve()
        try:
            src.relative_to(root)
        except ValueError:
            raise _err(f"payload source escapes the source root: {spec.source!r}")
        if not src.exists():
            raise _err(f"payload source not found: {spec.source!r} (resolved to {src})", code="payload_missing", source=str(src))
        if src.is_dir():
            if spec.dest is None:
                dest_prefix = src.name
            elif spec.dest in (".", "./"):
                dest_prefix = ""
            else:
                dest_prefix = spec.dest.rstrip("/")
            excludes = tuple(spec.exclude) + (() if spec.include_pdb else ("*.pdb",))
            count = 0
            for child in sorted(src.rglob("*")):
                if not child.is_file():
                    continue
                rel = child.relative_to(src).as_posix()
                if _matches_exclude(rel, excludes):
                    continue
                add(f"{dest_prefix}/{rel}" if dest_prefix else rel, child.resolve(), spec)
                count += 1
            if count == 0:
                raise _err(f"payload directory contains no installable files: {spec.source!r}", code="payload_empty")
        else:
            if spec.dest in (".", "./"):
                raise _err(f"payload destination for a file must include a filename: {spec.source!r}", code="payload_invalid_dest")
            dest = spec.dest if spec.dest is not None else src.name
            if _matches_exclude(dest.rsplit("/", 1)[-1], spec.exclude):
                continue
            add(dest, src, spec)

    result = sorted(files.values(), key=lambda f: f.dest)
    dests = {f.dest for f in result}
    if manifest.exe_rel not in dests:
        raise _err(
            f"app.launch target {manifest.exe_rel!r} is not among installed payload files",
            code="payload_missing_launch",
            launch=manifest.exe_rel,
            hint="Add it to [[payload]] or fix app.launch.",
        )
    icon_rel = manifest.shortcut_icon_rel
    if icon_rel not in dests:
        raise _err(
            f"windows.shortcut_icon target {icon_rel!r} is not among installed payload files",
            code="payload_missing_icon",
            shortcut_icon=icon_rel,
        )
    return result
