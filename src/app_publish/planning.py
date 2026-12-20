"""Desired-state computation, diffing and install planning."""

from __future__ import annotations

import copy
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import pe, processes, win_registry, win_shell
from .environment import Env
from .errors import AppPublishError, ManifestError
from .manifest import Manifest, PayloadFile, expand_payload
from .state import read_marker
from .uninstaller import uninstaller_commands
from .util import (
    expand_tokens,
    format_bytes,
    norm_win_path,
    now_iso,
    numeric_version,
    same_win_path,
    sha256_file,
    today_stamp,
)


@dataclass
class Context:
    manifest: Manifest
    env: Env
    payload: list[PayloadFile]
    version: str
    warnings: list[str] = field(default_factory=list)

    @property
    def app_root(self) -> Path:
        return self.env.app_root(self.manifest.id)

    @property
    def app_dir(self) -> Path:
        return self.app_root / "app"

    @property
    def prev_dir(self) -> Path:
        return self.app_root / "previous"

    @property
    def staging_dir(self) -> Path:
        return self.app_root / ".staging"


def derive_version_from_payload(manifest: Manifest, payload: list[PayloadFile]) -> str | None:
    exe = next((f for f in payload if f.dest == manifest.exe_rel), None)
    if exe is None or not exe.source.is_file():
        return None
    info = pe.parse_pe(exe.source)
    if info is None or not info.is_pe:
        return None
    candidates = [info.file_version, info.version_strings.get("_fixed_file_version")]
    for candidate in candidates:
        nums = numeric_version(candidate)
        if nums:
            return ".".join(str(n) for n in nums)
    return None


def make_context(manifest: Manifest, env: Env, *, require_source: bool, state: dict | None = None) -> Context:
    warnings: list[str] = []
    payload: list[PayloadFile] = []
    try:
        payload = expand_payload(manifest)
    except ManifestError as exc:
        if require_source:
            raise
        warnings.append(f"payload sources unavailable ({exc.code}: {exc.message}); using install state only")
    version = manifest.version
    if version is None and payload:
        version = derive_version_from_payload(manifest, payload)
    if version is None and state is not None:
        version = state.get("app", {}).get("version")
    if version is None:
        if require_source:
            raise ManifestError(
                "app.version is required when the launch target has no PE version resource",
                code="version_required",
                hints=["Set version = \"1.0.0\" under [app] or embed a version resource in the executable."],
            )
        version = "0.0.0"
    return Context(manifest=manifest, env=env, payload=payload, version=version, warnings=warnings)


def tokens_for(ctx: Context) -> dict[str, str]:
    m = ctx.manifest
    tokens = ctx.env.base_tokens(app_dir=ctx.app_dir)
    tokens.update(
        {
            "app_id": m.id,
            "version": ctx.version,
            "name": m.name,
            "publisher": m.publisher,
            "exe": str(ctx.app_dir / m.launch[0]),
        }
    )
    return tokens


def expand_launch_args(ctx: Context) -> list[str]:
    tokens = tokens_for(ctx)
    return [expand_tokens(a, tokens) for a in ctx.manifest.launch[1:]]


def desired_shortcuts(ctx: Context) -> list[dict]:
    m = ctx.manifest
    tokens = tokens_for(ctx)
    target = str(ctx.app_dir / m.launch[0])
    icon_location = f"{ctx.app_dir / m.shortcut_icon_rel},{m.windows.shortcut_icon_index}"
    args = [expand_tokens(a, tokens) for a in list(m.launch[1:]) + list(m.windows.shortcut_args)]
    arguments = subprocess.list2cmdline(args) if args else ""
    working_dir = expand_tokens(m.working_dir, tokens)
    out: list[dict] = []

    def add(kind: str, path: Path) -> None:
        out.append(
            {
                "kind": kind,
                "path": str(path),
                "target": target,
                "arguments": arguments,
                "working_dir": working_dir,
                "description": m.description,
                "icon_location": icon_location,
                "aumid": m.aumid,
                "window_style": 1,
            }
        )

    if m.start_menu_enabled:
        add("start_menu", ctx.env.start_menu / f"{m.start_menu_name}.lnk")
    if m.windows.desktop_shortcut:
        add("desktop", ctx.env.desktop / f"{m.name}.lnk")
    if m.windows.startup:
        add("startup", ctx.env.startup_folder / f"{m.name}.lnk")
    return out


def desired_registry(ctx: Context) -> list[dict]:
    tokens = tokens_for(ctx)
    out: list[dict] = []
    for spec in ctx.manifest.registry:
        hive, full_key = ctx.env.registry_key_for(spec.hive, spec.key)
        if isinstance(spec.data, str):
            data: Any = expand_tokens(spec.data, tokens)
        elif isinstance(spec.data, list):
            data = [expand_tokens(x, tokens) for x in spec.data]
        else:
            data = spec.data
        out.append(
            {
                "hive": hive,
                "key": spec.key,
                "full_key": full_key,
                "value": spec.value,
                "type": spec.type,
                "data": data,
            }
        )
    return out


def desired_firewall(ctx: Context) -> list[dict]:
    return [
        {
            "name": r.name,
            "display_name": r.display_name or r.name,
            "direction": r.direction,
            "action": r.action,
            "protocol": r.protocol,
            "ports": list(r.ports),
            "profile": r.profile,
            "description": r.description,
        }
        for r in ctx.manifest.firewall
    ]


def expanded_hooks(ctx: Context) -> dict[str, list[dict]]:
    tokens = tokens_for(ctx)
    out: dict[str, list[dict]] = {}
    for h in ctx.manifest.hooks:
        out.setdefault(h.on, []).append(
            {
                "on": h.on,
                "run": [expand_tokens(part, tokens) for part in h.run],
                "elevated": h.elevated,
                "timeout_secs": h.timeout_secs,
            }
        )
    return out


def make_state(
    ctx: Context,
    *,
    token: str,
    previous: dict | None,
    installed_at: str,
    installed_date: str,
) -> dict:
    m = ctx.manifest
    uninstaller = ctx.env.uninstallers_dir / f"{m.id}.ps1"
    unquiet, quiet = uninstaller_commands(uninstaller)
    env_hive, env_key = ctx.env.environment_key()
    add_to_path = m.windows.add_to_path
    path_state = {"hive": env_hive, "key": env_key, "entry": str(ctx.app_dir)} if add_to_path else None
    arp_hive, arp_key = ctx.env.uninstall_key(m.id)
    now = now_iso()
    payload_records = [{"path": f.dest, "sha256": f.sha256, "size": f.size} for f in ctx.payload]
    display_icon = f"{ctx.app_dir / m.shortcut_icon_rel},{m.windows.shortcut_icon_index}"
    registry = desired_registry(ctx)
    state = {
        "schema": 1,
        "tool_version": "0.1.0",
        "app": {
            "id": m.id,
            "name": m.name,
            "publisher": m.publisher,
            "description": m.description,
            "homepage": m.homepage,
            "license": m.license,
            "version": ctx.version,
            "kind": m.kind,
        },
        "manifest": {"path": str(m.path), "sha256": m.sha256},
        "install": {
            "dir": str(ctx.app_root),
            "app_dir": str(ctx.app_dir),
            "scope": ctx.env.scope,
            "marker_token": token,
            "installed_at": installed_at,
            "installed_date": installed_date,
            "updated_at": now,
        },
        "quit": {"args": list(m.quit_args or []), "timeout_secs": m.quit_timeout_secs},
        "payload": {
            "launch": list(m.launch),
            "working_dir": m.working_dir,
            "files": payload_records,
            "bytes": sum(f.size for f in ctx.payload),
        },
        "shell": {
            "shortcuts": desired_shortcuts(ctx),
            "uninstall_key": {"hive": arp_hive, "key": arp_key},
            "uninstaller": str(uninstaller),
            "uninstaller_command": unquiet,
            "quiet_uninstaller_command": quiet,
            "display_icon": display_icon,
            "uninstaller_sha256": None,
        },
        "registry": registry,
        "firewall": {
            "exe_path": str(ctx.app_dir / m.launch[0]),
            "rules": desired_firewall(ctx),
        },
        "path": path_state,
        "hooks": expanded_hooks(ctx),
        "data_dirs": [expand_tokens(d, tokens_for(ctx)) for d in m.data_dirs],
        "pending_elevated": [],
        "previous": previous,
        "state_file": str(ctx.env.state_dir / f"{m.id}.json"),
        "installed_at": installed_at,
        "updated_at": now,
    }
    return state


def snapshot_state(state: dict) -> dict:
    snap = copy.deepcopy({k: v for k, v in state.items() if k != "previous"})
    snap["previous"] = None
    snap["pending_elevated"] = []
    return snap


def arp_values_from_state(state: dict) -> list[dict]:
    app = state["app"]
    shell = state["shell"]
    payload = state["payload"]
    values: list[dict] = [
        {"name": "DisplayName", "data": app["name"], "type": "string"},
        {"name": "DisplayVersion", "data": app["version"], "type": "string"},
        {"name": "Publisher", "data": app.get("publisher") or app["name"], "type": "string"},
        {"name": "DisplayIcon", "data": shell["display_icon"], "type": "string"},
        {"name": "InstallLocation", "data": state["install"]["dir"], "type": "string"},
        {"name": "UninstallString", "data": shell["uninstaller_command"], "type": "string"},
        {"name": "QuietUninstallString", "data": shell["quiet_uninstaller_command"], "type": "string"},
        {"name": "InstallDate", "data": state["install"]["installed_date"], "type": "string"},
        {"name": "NoModify", "data": 1, "type": "dword"},
        {"name": "NoRepair", "data": 1, "type": "dword"},
        {"name": "EstimatedSize", "data": max(1, (int(payload["bytes"]) + 1023) // 1024), "type": "dword"},
    ]
    if app.get("homepage"):
        values.append({"name": "URLInfoAbout", "data": app["homepage"], "type": "string"})
    if app.get("description"):
        values.append({"name": "Comments", "data": app["description"], "type": "string"})
    return values


def payload_diff(ctx: Context, state: dict | None) -> dict:
    new_map = {f.dest: {"sha256": f.sha256, "size": f.size} for f in ctx.payload}
    old_map: dict[str, dict] = {}
    if state:
        old_map = {f["path"]: {"sha256": f["sha256"], "size": f.get("size", 0)} for f in state["payload"]["files"]}
    added = sorted(set(new_map) - set(old_map))
    removed = sorted(set(old_map) - set(new_map))
    changed_files = sorted(d for d in new_map if d in old_map and new_map[d]["sha256"] != old_map[d]["sha256"])
    added_bytes = sum(new_map[d]["size"] for d in added + changed_files)
    return {
        "added": added,
        "changed": changed_files,
        "removed": removed,
        "files": len(new_map),
        "bytes": sum(v["size"] for v in new_map.values()),
        "added_bytes": added_bytes,
        "changed": bool(added or changed_files or removed),
    }


def installed_files_intact(app_dir: Path, state: dict | None) -> tuple[bool, dict]:
    issues: dict = {"missing": [], "size_mismatch": [], "marker": False}
    if state is None or not app_dir.is_dir():
        return False, issues
    marker = read_marker(app_dir)
    issues["marker"] = bool(marker and marker.get("id") == state["app"]["id"])
    for f in state["payload"]["files"]:
        p = app_dir / Path(*f["path"].split("/"))
        if not p.is_file():
            issues["missing"].append(f["path"])
        elif p.stat().st_size != f.get("size", -1):
            issues["size_mismatch"].append(f["path"])
    ok = issues["marker"] and not issues["missing"] and not issues["size_mismatch"]
    return ok, issues


def _text_eq(a: Any, b: Any) -> bool:
    return (a or "").strip() == (b or "").strip()


def _text_eq_ci(a: Any, b: Any) -> bool:
    return (a or "").strip().lower() == (b or "").strip().lower()


def compare_shortcut(actual: dict, expected: dict) -> list[str]:
    if not actual or not actual.get("exists"):
        return ["missing"]
    mism: list[str] = []
    if not same_win_path(actual.get("target") or "", expected.get("target") or ""):
        mism.append("target")
    if not _text_eq(actual.get("arguments"), expected.get("arguments")):
        mism.append("arguments")
    if not same_win_path(actual.get("working_directory") or "", expected.get("working_dir") or ""):
        mism.append("working_dir")
    if not _text_eq(actual.get("description"), expected.get("description")):
        mism.append("description")
    if not _text_eq_ci(str(actual.get("icon_location") or "").replace("/", "\\"), str(expected.get("icon_location") or "").replace("/", "\\")):
        mism.append("icon_location")
    if not _text_eq(actual.get("aumid"), expected.get("aumid")):
        mism.append("aumid")
    return mism


def _data_equal(actual: Any, expected: Any, rtype: str) -> bool:
    if rtype in ("dword", "qword"):
        try:
            return int(actual) == int(expected)
        except Exception:
            return False
    if rtype == "multi_string":
        try:
            return [str(x) for x in actual] == [str(x) for x in expected]
        except Exception:
            return False
    return str(actual) == str(expected)


def _parse_ports(local_port: str) -> tuple[int, ...]:
    ports: list[int] = []
    for part in str(local_port or "").split(","):
        part = part.strip()
        if not part or part.lower() == "any":
            continue
        if "-" in part:
            lo, _, hi = part.partition("-")
            try:
                ports.extend(range(int(lo), int(hi) + 1))
            except ValueError:
                continue
        else:
            try:
                ports.append(int(part))
            except ValueError:
                continue
    return tuple(sorted(set(ports)))


def firewall_rule_mismatches(actual: dict, desired: dict, exe_path: str) -> list[str]:
    if not actual or not actual.get("exists"):
        return ["missing"]
    mism: list[str] = []
    enabled = str(actual.get("enabled", "")).strip().lower()
    if enabled not in ("true", "1", "enabled", "yes"):
        mism.append("enabled")
    if str(actual.get("action", "")).strip().lower() != "allow":
        mism.append("action")
    if str(actual.get("direction", "")).strip().lower() != desired["direction"].lower():
        mism.append("direction")
    if str(actual.get("protocol", "")).strip().lower() != desired["protocol"].lower():
        mism.append("protocol")
    want_display = str(desired.get("display_name") or "").strip()
    if want_display and str(actual.get("display_name") or "").strip().lower() != want_display.lower():
        mism.append("display_name")
    if _parse_ports(str(actual.get("local_port", ""))) != tuple(sorted(desired["ports"])):
        mism.append("ports")
    want_profile = desired["profile"].lower()
    actual_parts = {p.strip().lower() for p in str(actual.get("profile", "")).split(",") if p.strip()}
    if want_profile == "any":
        if actual_parts != {"any"}:
            mism.append("profile")
    elif want_profile not in actual_parts:
        mism.append("profile")
    program = str(actual.get("program") or "")
    if not program or not same_win_path(program, exe_path):
        mism.append("program")
    return mism


def integration_status(ctx: Context, state: dict | None, *, force_all: bool) -> dict:
    """Compare desired integrations against live OS state (or plan a full rewrite)."""
    token = state["install"]["marker_token"] if state else "pending"
    installed_at = state["install"]["installed_at"] if state else now_iso()
    installed_date = state["install"]["installed_date"] if state else today_stamp()
    previous = state.get("previous") if state else None
    target = make_state(ctx, token=token, previous=previous, installed_at=installed_at, installed_date=installed_date)

    result: dict = {
        "target_state": target,
        "shortcuts_write": [],
        "shortcuts_remove": [],
        "shortcut_details": {},
        "arp_write": False,
        "arp_reasons": [],
        "arp_remove_key": None,
        "registry_write": [],
        "registry_remove": [],
        "path_add": False,
        "path_remove": False,
        "firewall_write": False,
        "firewall_remove": [],
        "firewall_reasons": [],
        "firewall_error": None,
        "uninstaller_write": False,
    }

    desired_shortcuts_list = target["shell"]["shortcuts"]
    if force_all or state is None:
        result["shortcuts_write"] = list(desired_shortcuts_list)
        result["arp_write"] = True
        result["registry_write"] = list(target["registry"])
        result["path_add"] = bool(target.get("path"))
        result["firewall_write"] = bool(target["firewall"]["rules"])
        result["uninstaller_write"] = True
        if state is not None:
            desired_paths_all = {s["path"] for s in desired_shortcuts_list}
            result["shortcuts_remove"] = [s["path"] for s in state["shell"].get("shortcuts", []) if s["path"] not in desired_paths_all]
            desired_reg_ids = {(e["hive"], e["full_key"], e["value"]) for e in target["registry"]}
            result["registry_remove"] = [e for e in state.get("registry", []) if (e["hive"], e["full_key"], e["value"]) not in desired_reg_ids]
            if state.get("path") and not target.get("path"):
                result["path_remove"] = True
            desired_names = {r["name"] for r in target["firewall"]["rules"]}
            result["firewall_remove"] = [r["name"] for r in state.get("firewall", {}).get("rules", []) if r["name"] not in desired_names]
            old_key = state["shell"]["uninstall_key"]
            new_key = target["shell"]["uninstall_key"]
            if (old_key.get("hive"), old_key.get("key")) != (new_key.get("hive"), new_key.get("key")):
                result["arp_remove_key"] = old_key
        return result

    # ---- shortcuts -------------------------------------------------------
    desired_paths = {s["path"] for s in desired_shortcuts_list}
    for desired in desired_shortcuts_list:
        try:
            actual = win_shell.shortcut_read(Path(desired["path"]))
        except AppPublishError as exc:
            actual = {"exists": False, "error": exc.message}
        mism = compare_shortcut(actual, desired)
        if mism:
            result["shortcuts_write"].append(desired)
            result["shortcut_details"][desired["path"]] = mism
    result["shortcuts_remove"] = [s["path"] for s in state["shell"].get("shortcuts", []) if s["path"] not in desired_paths]

    # ---- Apps & Features -------------------------------------------------
    un_key = state["shell"]["uninstall_key"]
    target_key = target["shell"]["uninstall_key"]
    if (un_key.get("hive"), un_key.get("key")) != (target_key.get("hive"), target_key.get("key")):
        result["arp_remove_key"] = un_key
    arp_hive, arp_key = target_key["hive"], target_key["key"]
    if not win_registry.key_exists(arp_hive, arp_key):
        result["arp_reasons"].append("key missing")
    else:
        for val in arp_values_from_state(target):
            got = win_registry.read_value(arp_hive, arp_key, val["name"])
            if got is None:
                result["arp_reasons"].append(f"{val['name']} missing")
                continue
            actual_data, actual_type = got
            if actual_type != val["type"] or not _data_equal(actual_data, val["data"], val["type"]):
                result["arp_reasons"].append(f"{val['name']} mismatch")
    result["arp_write"] = bool(result["arp_reasons"])

    # ---- declared registry ----------------------------------------------
    desired_reg = target["registry"]
    desired_reg_ids = {(e["hive"], e["full_key"], e["value"]) for e in desired_reg}
    for entry in desired_reg:
        got = win_registry.read_value(entry["hive"], entry["full_key"], entry["value"])
        if got is None or got[1] != entry["type"] or not _data_equal(got[0], entry["data"], entry["type"]):
            result["registry_write"].append(entry)
    result["registry_remove"] = [e for e in state.get("registry", []) if (e["hive"], e["full_key"], e["value"]) not in desired_reg_ids]

    # ---- PATH ------------------------------------------------------------
    env_hive, env_key = ctx.env.environment_key()
    target_path = target.get("path")
    old_path = state.get("path")
    if target_path:
        entries = win_registry.get_path_entries(env_hive, env_key)[0]
        entry_norm = target_path["entry"].rstrip("\\/").lower()
        present = any(p.strip().rstrip("\\/").lower() == entry_norm for p in entries)
        result["path_add"] = not present
    elif old_path:
        result["path_remove"] = True

    # ---- firewall --------------------------------------------------------
    desired_rules = target["firewall"]["rules"]
    old_rules = state.get("firewall", {}).get("rules", [])
    desired_names = {r["name"] for r in desired_rules}
    result["firewall_remove"] = [r["name"] for r in old_rules if r["name"] not in desired_names]
    if desired_rules:
        if ctx.env.sandbox is not None:
            result["firewall_write"] = True
            result["firewall_error"] = "sandbox mode does not touch the Windows firewall"
            result["firewall_reasons"] = ["sandbox"]
        else:
            try:
                actual_rules = win_shell.firewall_query([r["name"] for r in desired_rules])
                by_name = {r.get("name"): r for r in actual_rules}
                reasons: list[str] = []
                for rule in desired_rules:
                    mism = firewall_rule_mismatches(by_name.get(rule["name"], {}), rule, str(ctx.app_dir / ctx.manifest.launch[0]))
                    if mism:
                        reasons.append(f"{rule['name']}: {','.join(mism)}")
                result["firewall_reasons"] = reasons
                result["firewall_write"] = bool(reasons)
            except AppPublishError as exc:
                result["firewall_write"] = True
                result["firewall_error"] = exc.message
                result["firewall_reasons"] = [f"query failed: {exc.message}"]

    # ---- generated uninstaller ------------------------------------------
    uninst = Path(target["shell"]["uninstaller"])
    uninst_ok = False
    if uninst.is_file() and uninst.stat().st_size > 0:
        expected_hash = state["shell"].get("uninstaller_sha256")
        uninst_ok = bool(expected_hash and sha256_file(uninst) == expected_hash) and state.get("manifest", {}).get("sha256") == ctx.manifest.sha256
    result["uninstaller_write"] = not uninst_ok
    return result


def integration_changed(integ: dict) -> bool:
    return bool(
        integ["shortcuts_write"]
        or integ["shortcuts_remove"]
        or integ["arp_write"]
        or integ["arp_remove_key"]
        or integ["registry_write"]
        or integ["registry_remove"]
        or integ["path_add"]
        or integ["path_remove"]
        or integ["firewall_write"]
        or integ["firewall_remove"]
        or integ["uninstaller_write"]
    )


def ownership_issue(ctx: Context, state: dict | None) -> str | None:
    if state is not None:
        recorded = state.get("install", {}).get("dir")
        if recorded and not same_win_path(recorded, ctx.app_root):
            return f"install state points at a different directory ({recorded}) than this environment ({ctx.app_root})"
    if ctx.app_dir.exists():
        marker = read_marker(ctx.app_dir)
        if not marker or marker.get("id") != ctx.manifest.id:
            return f"install directory exists but is not marked as owned by app-publish: {ctx.app_dir}"
    if ctx.prev_dir.exists():
        marker = read_marker(ctx.prev_dir)
        if not marker or marker.get("id") != ctx.manifest.id:
            return f"previous-version directory is not marked as owned by app-publish: {ctx.prev_dir}"
    return None


def elevation_reasons(manifest: Manifest, env: Env, state: dict | None, command: str) -> list[str]:
    reasons: list[str] = []
    if env.scope == "machine":
        reasons.append("windows.scope = machine (all-users install)")
    if command in ("install", "update"):
        if manifest.firewall:
            reasons.append("firewall rules")
        if any(r.hive == "HKLM" for r in manifest.registry):
            reasons.append("HKLM registry entries")
        if any(h.elevated and h.on in ("post_install", "pre_update") for h in manifest.hooks):
            reasons.append("elevated install hooks")
        if state:
            old_names = {r["name"] for r in state.get("firewall", {}).get("rules", [])}
            new_names = {r.name for r in manifest.firewall}
            if old_names - new_names:
                reasons.append("remove old firewall rules")
    elif command == "rollback":
        prev = (state or {}).get("previous")
        rule_sets = []
        for st in (state, prev):
            if st and st.get("firewall", {}).get("rules"):
                rule_sets.append(True)
            if st and st.get("shell", {}).get("uninstall_key", {}).get("hive") == "HKLM":
                reasons.append("HKLM uninstall registration")
            if st and any(r.get("hive") == "HKLM" for r in st.get("registry", [])):
                reasons.append("HKLM registry entries")
        if rule_sets:
            reasons.append("firewall rules")
    elif command == "uninstall":
        if state:
            if state.get("firewall", {}).get("rules"):
                reasons.append("firewall rules")
            if state.get("shell", {}).get("uninstall_key", {}).get("hive") == "HKLM":
                reasons.append("HKLM uninstall registration")
            if any(r.get("hive") == "HKLM" for r in state.get("registry", [])):
                reasons.append("HKLM registry entries")
            hook_lists = state.get("hooks", {}).get("pre_uninstall", []) + state.get("hooks", {}).get("post_uninstall", [])
            if any(h.get("elevated") for h in hook_lists):
                reasons.append("elevated uninstall hooks")
    elif command == "plan":
        if manifest.firewall:
            reasons.append("firewall rules")
        if any(r.hive == "HKLM" for r in manifest.registry):
            reasons.append("HKLM registry entries")
        if any(h.elevated for h in manifest.hooks):
            reasons.append("elevated hooks")
    # dedupe, preserve order
    seen: set[str] = set()
    out: list[str] = []
    for r in reasons:
        if r not in seen:
            seen.add(r)
            out.append(r)
    return out


def _shortcut_conflicts(ctx: Context, state: dict | None) -> list[dict]:
    if state is not None:
        return []
    out: list[dict] = []
    for desired in desired_shortcuts(ctx):
        path = Path(desired["path"])
        try:
            actual = win_shell.shortcut_read(path)
        except AppPublishError:
            continue
        if not actual.get("exists"):
            continue
        mism = compare_shortcut(actual, desired)
        if not mism:
            continue
        existing_target = str(actual.get("target") or "")
        out.append(
            {
                "kind": "shortcut",
                "path": str(path),
                "existing_target": existing_target,
                "expected_target": desired["target"],
                "mismatches": mism,
                "message": f"existing shortcut {path} points to {existing_target or 'another target'} instead of {desired['target']}; installing will replace it",
            }
        )
    return out


def _arp_conflicts(ctx: Context, state: dict | None) -> list[dict]:
    hive, target_key = ctx.env.uninstall_key(ctx.manifest.id)
    parent, _, target_leaf = target_key.rpartition("\\")
    if not parent:
        return []
    wanted = {ctx.manifest.name.strip().lower(), ctx.manifest.id.strip().lower()}
    out: list[dict] = []
    for leaf in win_registry.enum_subkeys(hive, parent):
        if leaf.lower() == target_leaf.lower():
            continue
        key = parent + "\\" + leaf
        display = win_registry.read_value(hive, key, "DisplayName")
        display_text = str(display[0]) if display else ""
        if display_text.strip().lower() not in wanted:
            continue
        uninstall = win_registry.read_value(hive, key, "UninstallString")
        location = win_registry.read_value(hive, key, "InstallLocation")
        out.append(
            {
                "kind": "arp",
                "key": f"{hive}\\{key}",
                "display_name": display_text,
                "uninstall_string": str(uninstall[0]) if uninstall else "",
                "install_location": str(location[0]) if location else "",
                "message": f"existing Apps & Features entry {hive}\\{key} ({display_text}) is not managed by app-publish; uninstall it before installing or it will be left orphaned",
            }
        )
    return out


def _directory_conflicts(ctx: Context) -> list[dict]:
    parent = ctx.app_root.parent
    if not parent.is_dir():
        return []
    names = {ctx.manifest.name.strip().lower(), ctx.manifest.id.strip().lower()}
    out: list[dict] = []
    try:
        children = list(parent.iterdir())
    except OSError:
        return []
    for child in children:
        if same_win_path(child, ctx.app_root) or not child.is_dir():
            continue
        if child.name.strip().lower() not in names:
            continue
        out.append(
            {
                "kind": "directory",
                "path": str(child),
                "message": f"existing directory {child} is not managed by app-publish (possibly an older manual install); remove it first to avoid two copies of {ctx.manifest.name}",
            }
        )
    return out


def _port_conflicts(ctx: Context) -> list[dict]:
    wanted: set[int] = set()
    for rule in ctx.manifest.firewall:
        wanted.update(rule.ports)
    if not wanted:
        return []
    try:
        listeners = processes.port_listeners(wanted)
    except Exception:
        return []
    app_root_norm = norm_win_path(ctx.app_root)
    prefix = app_root_norm if app_root_norm.endswith("\\") else app_root_norm + "\\"
    out: list[dict] = []
    for item in listeners:
        pid = int(item.get("pid") or 0)
        if pid <= 4:
            continue
        exe = str(item.get("exe") or "")
        if exe:
            norm = norm_win_path(exe)
            if norm == app_root_norm or norm.startswith(prefix):
                continue
        port = int(item["port"])
        proto = str(item["protocol"]).upper()
        owner = f"PID {pid}" + (f" ({exe})" if exe else "")
        out.append(
            {
                "kind": "port",
                "protocol": item["protocol"],
                "port": port,
                "pid": pid,
                "exe": exe,
                "message": f"{proto} port {port} is already in use by {owner}, which is outside {ctx.app_root}; close the old instance to free the port",
            }
        )
    return out


def _firewall_conflicts(ctx: Context, scan: bool) -> list[dict]:
    if not scan or not ctx.manifest.firewall:
        return []
    queries = [{"protocol": r.protocol, "ports": list(r.ports)} for r in ctx.manifest.firewall]
    try:
        rules = win_shell.firewall_scan(queries)
    except AppPublishError:
        return []
    desired_names = {r.name.lower() for r in ctx.manifest.firewall}
    out: list[dict] = []
    for rule in rules:
        name = str(rule.get("name") or "")
        if not name or name.lower() in desired_names:
            continue
        enabled = str(rule.get("enabled", "")).strip().lower()
        if enabled not in ("true", "1", "enabled", "yes"):
            continue
        program = str(rule.get("program") or "")
        display = str(rule.get("display_name") or name)
        out.append(
            {
                "kind": "firewall",
                "name": name,
                "display_name": display,
                "program": program,
                "protocol": rule.get("protocol", ""),
                "ports": rule.get("ports", ""),
                "message": f"unrelated Allow firewall rule {name} ({display}) targets {program or 'any program'} on port(s) {rule.get('ports', '')} and is not managed by app-publish (it will not be modified)",
            }
        )
    return out


def detect_conflicts(ctx: Context, state: dict | None, *, scan_firewall: bool | None = None) -> list[dict]:
    """Find existing things outside our install root that would collide or be orphaned."""
    scan = (ctx.env.sandbox is None) if scan_firewall is None else bool(scan_firewall)
    conflicts: list[dict] = []
    conflicts.extend(_shortcut_conflicts(ctx, state))
    conflicts.extend(_arp_conflicts(ctx, state))
    conflicts.extend(_directory_conflicts(ctx))
    conflicts.extend(_port_conflicts(ctx))
    conflicts.extend(_firewall_conflicts(ctx, scan))
    return conflicts


def compute_install_plan(
    ctx: Context,
    state: dict | None,
    *,
    command: str = "install",
    force: bool = False,
    force_reinstall: bool = False,
) -> dict:
    env = ctx.env
    installed = bool(state is not None and ctx.app_dir.exists())
    intact, file_issues = installed_files_intact(ctx.app_dir, state) if installed else (False, {"missing": [], "size_mismatch": [], "marker": False})
    version_changed = bool(state is not None and state["app"]["version"] != ctx.version)
    pdiff = payload_diff(ctx, state)
    need_payload = bool(state is None or force_reinstall or version_changed or pdiff["changed"] or (state is not None and not intact))
    integ = integration_status(ctx, state, force_all=need_payload)
    state_update = state is None or state.get("manifest", {}).get("sha256") != ctx.manifest.sha256
    changed = bool(need_payload or integration_changed(integ) or state_update)
    running = [p.to_dict() for p in processes.pids_under(ctx.app_root)] if ctx.app_root.exists() else []

    blockers: list[dict] = []
    own = ownership_issue(ctx, state)
    if own:
        blockers.append({"code": "ownership_violation", "message": own, "exit_code": 1})
    if need_payload and running:
        if not ctx.manifest.quit_args and not force:
            blockers.append(
                {
                    "code": "app_running",
                    "message": f"{ctx.manifest.name} is running ({', '.join(str(p['pid']) for p in running)}) and no graceful quit hook is declared",
                    "exit_code": 6,
                    "details": {"processes": running, "install_dir": str(ctx.app_root)},
                    "hints": [
                        "Declare [app] quit = [\"--quit\"] so updates can ask the app to exit cleanly.",
                        "Close the app manually, or pass --force to terminate only processes under this install directory.",
                    ],
                }
            )

    ecmd = "install" if command in ("install", "update", "plan") else command
    reasons = elevation_reasons(ctx.manifest, env, state, ecmd)
    needs_elevation = bool(reasons) and not env.is_admin

    actions: list[dict] = []
    if need_payload:
        if running:
            actions.append(
                {
                    "id": "quit",
                    "kind": "process",
                    "title": ("Force-stop " if force else "Gracefully quit ") + f"{len(running)} running process(es) under {ctx.app_root}",
                    "elevation": "user",
                    "details": {"processes": running, "method": "terminate" if force else "quit-args"},
                }
            )
        actions.append(
            {
                "id": "stage",
                "kind": "stage",
                "title": f"Stage {len(ctx.payload)} files ({format_bytes(pdiff['bytes'])})",
                "elevation": "user",
                "details": {"files": len(ctx.payload), "bytes": pdiff["bytes"], "added": pdiff["added"], "changed": pdiff["changed"], "removed": pdiff["removed"], "file_issues": file_issues},
            }
        )
        if state is not None:
            for hook in integ["target_state"]["hooks"].get("pre_update", []):
                actions.append(
                    {
                        "id": "hook:pre_update",
                        "kind": "hook",
                        "title": "Run pre_update hook: " + " ".join(hook["run"][:2]),
                        "elevation": "elevated" if hook["elevated"] else "user",
                        "details": {"run": hook["run"]},
                    }
                )
        actions.append(
            {
                "id": "swap",
                "kind": "swap",
                "title": ("Install files into " if state is None else "Atomically replace files in ") + str(ctx.app_dir) + (" (keeps previous version)" if state is not None else ""),
                "elevation": "user",
                "details": {"app_dir": str(ctx.app_dir), "previous_kept": state is not None},
            }
        )
    for sc in integ["shortcuts_write"]:
        actions.append(
            {
                "id": f"shortcut.write:{sc['kind']}",
                "kind": "shortcut",
                "title": f"Write {sc['kind'].replace('_', ' ')} shortcut {sc['path']}",
                "elevation": "user",
                "details": sc,
            }
        )
    for path in integ["shortcuts_remove"]:
        actions.append({"id": "shortcut.remove", "kind": "shortcut", "title": f"Remove stale shortcut {path}", "elevation": "user", "details": {"path": path}})
    if integ["uninstaller_write"]:
        actions.append(
            {
                "id": "uninstaller.write",
                "kind": "uninstaller",
                "title": f"Write standalone uninstaller {integ['target_state']['shell']['uninstaller']}",
                "elevation": "user",
                "details": {"path": integ["target_state"]["shell"]["uninstaller"]},
            }
        )
    if integ["arp_remove_key"]:
        actions.append({"id": "arp.remove_old", "kind": "registry", "title": "Remove stale Apps & Features entry", "elevation": "elevated" if integ["arp_remove_key"].get("hive") == "HKLM" else "user", "details": integ["arp_remove_key"]})
    if integ["arp_write"]:
        key = integ["target_state"]["shell"]["uninstall_key"]
        actions.append(
            {
                "id": "arp.write",
                "kind": "registry",
                "title": f"Register Apps & Features entry {key['hive']}\\{key['key']}",
                "elevation": "elevated" if key.get("hive") == "HKLM" else "user",
                "details": {"hive": key["hive"], "key": key["key"], "reasons": integ["arp_reasons"]},
            }
        )
    for entry in integ["registry_write"]:
        actions.append(
            {
                "id": "registry.write:" + entry["full_key"] + "\\" + (entry["value"] or "(Default)"),
                "kind": "registry",
                "title": f"Set {entry['hive']}\\{entry['full_key']}\\{entry['value'] or '(Default)'} = {entry['data']!r}",
                "elevation": "elevated" if entry["hive"] == "HKLM" else "user",
                "details": entry,
            }
        )
    if integ["registry_remove"]:
        actions.append(
            {
                "id": "registry.remove",
                "kind": "registry",
                "title": f"Remove {len(integ['registry_remove'])} stale registry value(s)",
                "elevation": "elevated" if any(e["hive"] == "HKLM" for e in integ["registry_remove"]) else "user",
                "details": {"entries": integ["registry_remove"]},
            }
        )
    if integ["path_add"]:
        pth = integ["target_state"]["path"]
        actions.append({"id": "path.add", "kind": "path", "title": f"Add {pth['entry']} to the user PATH", "elevation": "user", "details": pth})
    if integ["path_remove"]:
        actions.append({"id": "path.remove", "kind": "path", "title": "Remove this app's directory from PATH", "elevation": "user", "details": state.get("path") if state else None})
    if integ["firewall_write"] or integ["firewall_remove"]:
        actions.append(
            {
                "id": "firewall.ensure",
                "kind": "firewall",
                "title": ("Ensure " + str(len(integ["target_state"]["firewall"]["rules"])) + " firewall rule(s)") if integ["firewall_write"] else "Remove stale firewall rules",
                "elevation": "elevated",
                "details": {"rules": integ["target_state"]["firewall"]["rules"] if integ["firewall_write"] else [], "remove": integ["firewall_remove"], "reasons": integ["firewall_reasons"], "error": integ["firewall_error"]},
            }
        )
    if need_payload:
        for hook in integ["target_state"]["hooks"].get("post_install", []):
            actions.append(
                {
                    "id": "hook:post_install",
                    "kind": "hook",
                    "title": "Run post_install hook: " + " ".join(hook["run"][:2]),
                    "elevation": "elevated" if hook["elevated"] else "user",
                    "details": {"run": hook["run"]},
                }
            )
    if state_update and not need_payload:
        actions.append({"id": "state.update", "kind": "state", "title": "Update install state metadata", "elevation": "user", "details": {"manifest_sha256": ctx.manifest.sha256}})

    conflicts = detect_conflicts(ctx, state)
    warnings = list(ctx.warnings) + [c["message"] for c in conflicts]
    if integ["firewall_error"]:
        warnings.append(f"firewall status could not be fully determined: {integ['firewall_error']}")
    if needs_elevation:
        warnings.append("elevated steps are required: " + ", ".join(reasons))

    return {
        "conflicts": conflicts,
        "installed": installed,
        "installed_version": state["app"]["version"] if state else None,
        "target_version": ctx.version,
        "intact": intact,
        "file_issues": file_issues,
        "version_changed": version_changed,
        "payload_diff": pdiff,
        "need_payload": need_payload,
        "integrations": integ,
        "state_update": state_update,
        "changed": changed,
        "running": running,
        "blockers": blockers,
        "needs_elevation": needs_elevation,
        "elevation_reasons": reasons,
        "actions": actions,
        "warnings": warnings,
    }


def app_summary(ctx: Context, state: dict | None) -> dict:
    return {
        "id": ctx.manifest.id,
        "name": ctx.manifest.name,
        "publisher": ctx.manifest.publisher,
        "kind": ctx.manifest.kind,
        "target_version": ctx.version,
        "installed_version": state["app"]["version"] if state else None,
        "install_dir": str(ctx.app_root),
    }


def public_plan(plan: dict) -> dict:
    integ = plan["integrations"]
    return {
        "installed": plan["installed"],
        "installed_version": plan["installed_version"],
        "target_version": plan["target_version"],
        "changed": plan["changed"],
        "applicable": not plan["blockers"],
        "actions": plan["actions"],
        "blockers": plan["blockers"],
        "needs_elevation": plan["needs_elevation"],
        "elevation_reasons": plan["elevation_reasons"],
        "running_processes": plan["running"],
        "diffs": {
            "payload": plan["payload_diff"],
            "version_changed": plan["version_changed"],
            "files_intact": plan["intact"],
            "file_issues": plan["file_issues"],
            "shortcuts_write": [s["path"] for s in integ["shortcuts_write"]],
            "shortcuts_remove": integ["shortcuts_remove"],
            "arp_write": integ["arp_write"],
            "arp_reasons": integ["arp_reasons"],
            "registry_write": len(integ["registry_write"]),
            "registry_remove": len(integ["registry_remove"]),
            "path_add": integ["path_add"],
            "path_remove": integ["path_remove"],
            "firewall_write": integ["firewall_write"],
            "firewall_remove": integ["firewall_remove"],
            "firewall_reasons": integ["firewall_reasons"],
            "uninstaller_write": integ["uninstaller_write"],
        },
        "conflicts": plan.get("conflicts", []),
        "warnings": plan["warnings"],
    }
