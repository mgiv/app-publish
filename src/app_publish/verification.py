"""Verification checks: installed state, source/portable payload, launch smoke test."""

from __future__ import annotations

import shutil
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from . import icons, pe, processes, win_registry, win_shell
from .errors import AppPublishError
from .planning import (
    Context,
    arp_values_from_state,
    compare_shortcut,
    firewall_rule_mismatches,
    _data_equal,
)
from .state import read_marker
from .util import expand_tokens, format_bytes, now_iso, sha256_file


def check(cid: str, status: str, message: str, details: dict | None = None) -> dict:
    out: dict = {"id": cid, "status": status, "message": message}
    if details:
        out["details"] = details
    return out


def summarize(checks: list[dict]) -> dict:
    counts = {"pass": 0, "warn": 0, "fail": 0, "skip": 0}
    for c in checks:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    return {"ok": counts["fail"] == 0, "counts": counts}


def passed(checks: list[dict]) -> bool:
    return all(c["status"] != "fail" for c in checks)


def payload_checks(
    ctx: Context,
    version: str,
    resolve: Callable[[str], Path | None],
    *,
    check_source_icon: bool,
) -> list[dict]:
    m = ctx.manifest
    checks: list[dict] = []
    exe = resolve(m.exe_rel)
    info = pe.parse_pe(exe) if exe is not None and exe.is_file() else None
    if info is None:
        checks.append(check("pe.binary", "skip", "launch target is not a PE image; PE resource checks skipped"))
    else:
        checks.append(check("pe.arch", "pass", f"{info.arch}, subsystem={info.subsystem_kind}", {"is_64": info.is_64, "machine": info.machine}))
        if m.windows.arch:
            if info.arch == m.windows.arch:
                checks.append(check("pe.arch_matches", "pass", f"architecture {info.arch} matches windows.arch"))
            else:
                checks.append(check("pe.arch_matches", "fail", f"expected {m.windows.arch}, executable is {info.arch}", {"expected": m.windows.arch, "actual": info.arch}))
        policy = m.windows.console
        sub = info.subsystem_kind
        if policy == "require-gui":
            checks.append(check("pe.subsystem", "pass" if sub == "gui" else "fail", f"subsystem {sub} (policy require-gui)", {"subsystem": info.subsystem}))
        elif policy == "require-console":
            checks.append(check("pe.subsystem", "pass" if sub == "console" else "fail", f"subsystem {sub} (policy require-console)", {"subsystem": info.subsystem}))
        elif policy == "hybrid":
            checks.append(check("pe.subsystem", "pass", f"subsystem {sub} (hybrid console policy)", {"subsystem": info.subsystem}))
        else:
            if m.kind in ("gui", "tray") and sub == "console":
                checks.append(
                    check(
                        "pe.subsystem",
                        "warn",
                        "GUI/tray app has a console subsystem; launching from a shortcut can flash a console window",
                        {"subsystem": info.subsystem},
                    )
                )
            elif m.kind == "cli" and sub == "gui":
                checks.append(check("pe.subsystem", "warn", "CLI app has a GUI subsystem; stdout/stderr will not attach to a console", {"subsystem": info.subsystem}))
            else:
                checks.append(check("pe.subsystem", "pass", f"subsystem {sub} for kind {m.kind}", {"subsystem": info.subsystem}))
        if info.has_icon_group:
            checks.append(check("pe.icon_group", "pass", "embedded icon group: sizes " + ",".join(str(s) for s in info.icon_sizes), {"sizes": info.icon_sizes}))
        else:
            checks.append(check("pe.icon_group", "warn", "executable has no embedded icon group (shortcut icon may come from an .ico file)", {"sizes": []}))
        if not info.has_version_info or not (info.file_version or info.product_version):
            checks.append(check("pe.version_present", "warn", "executable has no version resource (FileVersion/ProductVersion)"))
            ver_file = None
        else:
            ver_file = info.file_version
            checks.append(
                check(
                    "pe.version_present",
                    "pass",
                    f"FileVersion={info.file_version or '?'}, ProductVersion={info.product_version or '?'}, ProductName={info.version_strings.get('ProductName', '?')}",
                    {"file_version": info.file_version, "product_version": info.product_version, "strings": {k: v for k, v in info.version_strings.items() if not k.startswith("_")}},
                )
            )
            from .util import versions_match

            if ver_file and versions_match(version, ver_file):
                checks.append(check("pe.version_matches", "pass", f"declared {version} matches FileVersion {ver_file}"))
            else:
                checks.append(
                    check(
                        "pe.version_matches",
                        "fail",
                        f"declared version {version} does not match FileVersion {ver_file}",
                        {"declared": version, "file_version": ver_file},
                    )
                )

    if check_source_icon and m.icon:
        src = (m.source_root / Path(*m.icon.split("/"))).resolve()
        if not src.is_file():
            checks.append(check("icon.source", "fail", f"declared icon source is missing: {m.icon}"))
        elif m.icon.lower().endswith(".ico"):
            health = icons.ico_health(src)
            if health["missing_small"]:
                checks.append(
                    check(
                        "icon.ico_sizes",
                        "fail",
                        f"{m.icon}: missing small sizes {health['missing_small']} (found {health['sizes']})",
                        health,
                    )
                )
            elif health.get("missing_256"):
                checks.append(check("icon.ico_sizes", "warn", f"{m.icon}: 256 px entry missing (found {health['sizes']})", health))
            else:
                checks.append(check("icon.ico_sizes", "pass", f"{m.icon}: sizes {health['sizes']}", health))
        else:
            checks.append(check("icon.source", "pass", f"{m.icon}: {src.stat().st_size} bytes", {"path": str(src)}))

    icon_rel = m.shortcut_icon_rel
    if icon_rel.lower().endswith(".ico"):
        icon_file = resolve(icon_rel)
        if icon_file is None or not icon_file.is_file():
            checks.append(check("icon.shortcut_file", "fail", f"installed shortcut icon file is missing: {icon_rel}"))
        else:
            health = icons.ico_health(icon_file)
            if health["missing_small"]:
                checks.append(check("icon.shortcut_file", "fail", f"{icon_rel}: missing small sizes {health['missing_small']} (found {health['sizes']})", health))
            elif health.get("missing_256"):
                checks.append(check("icon.shortcut_file", "warn", f"{icon_rel}: 256 px entry missing (found {health['sizes']})", health))
            else:
                checks.append(check("icon.shortcut_file", "pass", f"{icon_rel}: sizes {health['sizes']}", health))
    return checks


def _resolve_in(dir_path: Path) -> Callable[[str], Path | None]:
    def resolve(rel: str) -> Path | None:
        p = dir_path / Path(*rel.split("/"))
        return p if p.is_file() else None

    return resolve


def verify_installed(ctx: Context, state: dict | None, *, smoke: bool = False) -> dict:
    checks: list[dict] = []
    smoke_result: dict | None = None
    if state is None:
        checks.append(check("state.present", "fail", "no install state found for this app"))
        return {"ok": False, "checks": checks, "summary": summarize(checks), "smoke": None}
    checks.append(check("state.present", "pass", f"installed version {state['app']['version']}"))

    app_dir = Path(state["install"]["app_dir"])
    if not app_dir.is_dir():
        checks.append(check("files.present", "fail", f"install directory missing: {app_dir}"))
    else:
        missing: list[str] = []
        mismatched: list[str] = []
        for f in state["payload"]["files"]:
            p = app_dir / Path(*f["path"].split("/"))
            if not p.is_file():
                missing.append(f["path"])
                continue
            if p.stat().st_size != f.get("size") or sha256_file(p) != f["sha256"]:
                mismatched.append(f["path"])
        total = len(state["payload"]["files"])
        checks.append(check("files.present", "pass" if not missing else "fail", f"{total - len(missing)}/{total} files present", {"missing": missing} if missing else None))
        checks.append(check("files.hashes", "pass" if not mismatched else "fail", f"{total - len(mismatched)}/{total} file hashes match", {"mismatched": mismatched} if mismatched else None))
        marker = read_marker(app_dir)
        marker_ok = bool(marker and marker.get("id") == state["app"]["id"] and marker.get("token") == state["install"].get("marker_token"))
        checks.append(check("marker.ownership", "pass" if marker_ok else "fail", "ownership marker matches install state" if marker_ok else "ownership marker missing or does not match install state"))
        checks.extend(payload_checks(ctx, state["app"]["version"], _resolve_in(app_dir), check_source_icon=False))

    prev = Path(state["install"]["dir"]) / "previous"
    if prev.exists():
        pm = read_marker(prev)
        ok = bool(pm and pm.get("id") == state["app"]["id"])
        checks.append(check("previous.marker", "pass" if ok else "fail", "previous version directory is marked and available for rollback" if ok else "previous directory is not marked as owned"))

    shortcuts = state["shell"].get("shortcuts", [])
    if not shortcuts:
        checks.append(check("shortcuts.declared", "pass", "no shortcuts declared (CLI app)"))
    for desired in shortcuts:
        kind = desired.get("kind", "shortcut")
        path = Path(desired["path"])
        try:
            actual = win_shell.shortcut_read(path)
        except AppPublishError as exc:
            checks.append(check(f"shortcut.{kind}.exists", "fail", f"could not read shortcut {path}: {exc.message}"))
            continue
        mism = compare_shortcut(actual, desired)
        exists = bool(actual.get("exists"))
        checks.append(check(f"shortcut.{kind}.exists", "pass" if exists else "fail", f"{path} " + ("exists" if exists else "is missing")))
        if exists:
            checks.append(check(f"shortcut.{kind}.target", "pass" if "target" not in mism else "fail", f"target -> {desired['target']}" + ("" if "target" not in mism else f" (actual: {actual.get('target')})")))
            checks.append(
                check(
                    f"shortcut.{kind}.aumid",
                    "pass" if "aumid" not in mism else "fail",
                    f"AppUserModelID = {desired.get('aumid')}" + ("" if "aumid" not in mism else f" (actual: {actual.get('aumid')!r})"),
                )
            )
            meta = [k for k in ("arguments", "working_dir", "description", "icon_location") if k in mism]
            checks.append(
                check(
                    f"shortcut.{kind}.metadata",
                    "pass" if not meta else "fail",
                    "working_dir/arguments/description/icon match" if not meta else f"mismatched fields: {', '.join(meta)}",
                    {"mismatches": mism} if mism else None,
                )
            )
            icon_file = str(desired.get("icon_location") or "").rsplit(",", 1)[0]
            if icon_file:
                ip = Path(icon_file)
                ok = ip.is_file()
                checks.append(check(f"shortcut.{kind}.icon_file", "pass" if ok else "fail", f"icon target {ip}" + ("" if ok else " is missing")))

    arp_hive = state["shell"]["uninstall_key"]["hive"]
    arp_key = state["shell"]["uninstall_key"]["key"]
    if not win_registry.key_exists(arp_hive, arp_key):
        checks.append(check("arp.key", "fail", f"Apps & Features key missing: {arp_hive}\\{arp_key}"))
    else:
        checks.append(check("arp.key", "pass", f"Apps & Features key exists: {arp_hive}\\{arp_key}"))
        arp_mism: list[str] = []
        for val in arp_values_from_state(state):
            got = win_registry.read_value(arp_hive, arp_key, val["name"])
            if got is None:
                arp_mism.append(f"{val['name']}: missing")
            elif got[1] != val["type"] or not _data_equal(got[0], val["data"], val["type"]):
                arp_mism.append(f"{val['name']}: expected {val['data']!r}, got {got[0]!r}")
        checks.append(check("arp.values", "pass" if not arp_mism else "fail", f"{len(arp_values_from_state(state))} Apps & Features values present" if not arp_mism else f"{len(arp_mism)} ARP value mismatch(es)", {"mismatches": arp_mism} if arp_mism else None))

    uninst = Path(state["shell"]["uninstaller"])
    if not uninst.is_file() or uninst.stat().st_size == 0:
        checks.append(check("uninstaller.file", "fail", f"uninstaller missing: {uninst}"))
    else:
        expected_hash = state["shell"].get("uninstaller_sha256")
        hash_ok = (not expected_hash) or sha256_file(uninst) == expected_hash
        checks.append(check("uninstaller.file", "pass" if hash_ok else "fail", f"{uninst} ({uninst.stat().st_size} bytes)" + ("" if hash_ok else " hash does not match install state")))

    reg_mism: list[str] = []
    for entry in state.get("registry", []):
        got = win_registry.read_value(entry["hive"], entry["full_key"], entry["value"])
        label = f"{entry['hive']}\\{entry['full_key']}\\{entry['value'] or '(Default)'}"
        if got is None:
            reg_mism.append(f"{label}: missing")
        elif got[1] != entry["type"] or not _data_equal(got[0], entry["data"], entry["type"]):
            reg_mism.append(f"{label}: expected {entry['data']!r}, got {got[0]!r}")
    if state.get("registry"):
        checks.append(check("registry.values", "pass" if not reg_mism else "fail", f"{len(state['registry'])} declared registry value(s) match" if not reg_mism else f"{len(reg_mism)} registry value mismatch(es)", {"mismatches": reg_mism} if reg_mism else None))

    fw_rules = state.get("firewall", {}).get("rules", [])
    if fw_rules:
        if ctx.env.sandbox is not None:
            checks.append(check("firewall.rules", "skip", "sandbox mode: Windows firewall is not queried"))
        else:
            try:
                actual_rules = win_shell.firewall_query([r["name"] for r in fw_rules])
                by_name = {r.get("name"): r for r in actual_rules}
                fw_mism: list[str] = []
                exe_path = str(Path(state["install"]["app_dir"]) / state["payload"]["launch"][0])
                for rule in fw_rules:
                    got = by_name.get(rule["name"], {})
                    mism = firewall_rule_mismatches(got, rule, exe_path)
                    if mism:
                        fw_mism.append(f"{rule['name']}: {','.join(mism)}")
                checks.append(check("firewall.rules", "pass" if not fw_mism else "fail", f"{len(fw_rules)} firewall rule(s) match" if not fw_mism else f"{len(fw_mism)} firewall rule mismatch(es)", {"mismatches": fw_mism} if fw_mism else None))
            except AppPublishError as exc:
                checks.append(check("firewall.rules", "fail", f"firewall query failed: {exc.message}"))

    path_info = state.get("path")
    if path_info:
        env_hive, env_key = ctx.env.environment_key()
        entries = win_registry.get_path_entries(env_hive, env_key)[0]
        entry = path_info["entry"].rstrip("\\/").lower()
        present = any(p.strip().rstrip("\\/").lower() == entry for p in entries)
        checks.append(check("path.entry", "pass" if present else "fail", "install dir is on PATH" if present else "install dir is missing from PATH"))

    if app_dir.is_dir():
        running = processes.pids_under(state["install"]["dir"])
        if running:
            checks.append(check("process.state", "pass", "app is currently running (PID " + ", ".join(str(p.pid) for p in running) + ")", {"processes": [p.to_dict() for p in running]}))
        else:
            checks.append(check("process.state", "pass", "app is not running"))

    if smoke:
        exe = app_dir / Path(*state["payload"]["launch"][0].split("/"))
        smoke_result = smoke_test(ctx, exe_path=exe, work_dir=app_dir, scope="installed")
        checks.extend(smoke_checks(smoke_result, ctx.manifest.kind))

    summary = summarize(checks)
    return {"ok": summary["ok"], "checks": checks, "summary": summary, "smoke": smoke_result}


def verify_source(ctx: Context, *, smoke: bool = False) -> dict:
    checks: list[dict] = []
    missing: list[str] = []
    mismatched: list[str] = []
    for f in ctx.payload:
        if not f.source.is_file():
            missing.append(f.dest)
            continue
        if f.source.stat().st_size != f.size or sha256_file(f.source) != f.sha256:
            mismatched.append(f.dest)
    total = len(ctx.payload)
    checks.append(check("files.present", "pass" if not missing else "fail", f"{total - len(missing)}/{total} source payload files present", {"missing": missing} if missing else None))
    checks.append(check("files.hashes", "pass" if not mismatched else "fail", f"{total - len(mismatched)}/{total} source file hashes match", {"mismatched": mismatched} if mismatched else None))
    by_dest = {f.dest: f.source for f in ctx.payload}
    checks.extend(payload_checks(ctx, ctx.version, lambda rel: by_dest.get(rel), check_source_icon=True))
    smoke_result: dict | None = None
    if smoke:
        stage_root = ctx.env.staging_verify_dir / ("src-" + uuid.uuid4().hex[:8])
        try:
            stage_root.mkdir(parents=True, exist_ok=True)
            for f in ctx.payload:
                target = stage_root / Path(*f.dest.split("/"))
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(f.source, target)
            exe = stage_root / Path(*ctx.manifest.exe_rel.split("/"))
            smoke_result = smoke_test(ctx, exe_path=exe, work_dir=stage_root, scope="source", version=ctx.version)
            checks.extend(smoke_checks(smoke_result, ctx.manifest.kind))
        finally:
            shutil.rmtree(stage_root, ignore_errors=True)
            try:
                if ctx.env.staging_verify_dir.is_dir() and not any(ctx.env.staging_verify_dir.iterdir()):
                    ctx.env.staging_verify_dir.rmdir()
            except OSError:
                pass
    summary = summarize(checks)
    return {"ok": summary["ok"], "checks": checks, "summary": summary, "smoke": smoke_result, "scope": "source"}


def _window_is_helper(window: dict) -> bool:
    title = str(window.get("title") or "").strip().lower()
    cls = str(window.get("class") or "").strip().lower()
    if not title or "event target" in title or "event target" in cls:
        return True
    return False


def order_windows(windows: list[dict], expected_title: str | None = None) -> list[dict]:
    """Sort visible windows so the app's primary window comes first (helpers last)."""
    want = (expected_title or "").strip().lower()

    def rank(item: tuple[int, dict]) -> tuple[int, int]:
        idx, w = item
        title = str(w.get("title") or "").strip()
        low = title.lower()
        helper = _window_is_helper(w)
        if want and want in low and not helper:
            return (0, idx)
        if want and want in low:
            return (1, idx)
        if title and not helper:
            return (2, idx)
        if title:
            return (3, idx)
        return (4, idx)

    return [w for _, w in sorted(enumerate(windows), key=rank)]


def smoke_test(ctx: Context, *, exe_path: Path, work_dir: Path, scope: str, version: str | None = None) -> dict:
    m = ctx.manifest
    ver = version or ctx.version
    if m.kind == "cli" and m.verify.smoke_args is None:
        return {
            "attempted": False,
            "skipped": True,
            "pass": False,
            "scope": scope,
            "reason": "CLI smoke test needs [verify] smoke_args (for example [\"--version\"])",
        }
    tokens = ctx.env.base_tokens(app_dir=work_dir)
    tokens.update({"app_id": m.id, "version": ver, "name": m.name, "publisher": m.publisher, "exe": str(exe_path)})
    raw_args = list(m.verify.smoke_args) if m.verify.smoke_args is not None else list(m.launch[1:])
    args = [expand_tokens(a, tokens) for a in raw_args]
    cmd = [str(exe_path), *args]
    timeout_s = m.verify.smoke_timeout_ms / 1000.0
    expect_exit = m.verify.expect_exit
    start = time.monotonic()
    pid = 0
    alive = False
    exited = False
    exit_code: int | None = None
    windows: list[dict] = []
    cleaned = False
    passed_smoke = False
    reason = ""
    proc: subprocess.Popen | None = None
    try:
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if scope == "installed" or True else 0
        proc = subprocess.Popen(
            cmd,
            cwd=str(work_dir),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
        )
        pid = proc.pid
        if expect_exit:
            try:
                exit_code = proc.wait(timeout=timeout_s)
                exited = True
                alive = False
                passed_smoke = exit_code == 0
                reason = f"exited with code {exit_code}"
            except subprocess.TimeoutExpired:
                exited = False
                alive = True
                passed_smoke = False
                reason = f"expected the process to exit within {m.verify.smoke_timeout_ms} ms"
            windows = processes.windows_for_pid(pid) if alive else []
        else:
            deadline = time.monotonic() + timeout_s
            while True:
                rc = proc.poll()
                if rc is not None:
                    exited = True
                    alive = False
                    exit_code = rc
                    break
                windows = processes.windows_for_pid(pid)
                if windows or time.monotonic() >= deadline:
                    break
                time.sleep(0.1)
            rc = proc.poll()
            if rc is not None and not exited:
                exited = True
                alive = False
                exit_code = rc
            else:
                alive = rc is None
            if not windows and alive:
                windows = processes.windows_for_pid(pid)
            passed_smoke = bool(alive)
            if alive:
                reason = "process stayed alive" + (" and showed a window" if windows else " (no visible window)")
            else:
                reason = f"process exited early with code {exit_code}"
        # cleanup: only ever our exact PID
        if proc.poll() is None:
            if m.quit_args:
                try:
                    qargs = [expand_tokens(a, tokens) for a in m.quit_args]
                    subprocess.run([str(exe_path), *qargs], cwd=str(work_dir), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                except Exception:
                    pass
                remaining = processes.wait_for_exit([pid], min(m.quit_timeout_secs, 8.0))
                for rpid in remaining:
                    processes.terminate(rpid)
                if remaining:
                    processes.wait_for_exit(remaining, 3.0)
            else:
                processes.terminate(pid)
                processes.wait_for_exit([pid], 3.0)
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
        exited_after = proc.poll() is not None
        cleaned = exited_after and not processes.is_alive(pid)
    except OSError as exc:
        reason = f"could not start process: {exc}"
        passed_smoke = False
        cleaned = True
    except Exception as exc:  # pragma: no cover - defensive cleanup path
        reason = f"smoke test error: {exc}"
        passed_smoke = False
        if proc is not None and proc.poll() is None:
            try:
                processes.terminate(proc.pid)
                proc.wait(timeout=2)
            except Exception:
                pass
        cleaned = proc is None or proc.poll() is not None
    duration_ms = int((time.monotonic() - start) * 1000)
    expected_title = m.verify.smoke_window_title
    windows = order_windows(windows, expected_title)
    title_matched: bool | None = None
    if expected_title:
        want = expected_title.strip().lower()
        title_matched = any(want in str(w.get("title") or "").lower() for w in windows)
    return {
        "attempted": True,
        "skipped": False,
        "pass": bool(passed_smoke and cleaned),
        "scope": scope,
        "command": cmd,
        "pid": pid,
        "alive": alive,
        "exited": exited,
        "exit_code": exit_code,
        "window_detected": bool(windows),
        "windows": windows[:5],
        "primary_window": windows[0] if windows else None,
        "expected_window_title": expected_title,
        "window_title_matched": title_matched,
        "expect_exit": expect_exit,
        "cleaned_up": cleaned,
        "duration_ms": duration_ms,
        "reason": reason,
    }


def smoke_checks(smoke: dict, kind: str) -> list[dict]:
    if smoke.get("skipped"):
        return [check("smoke.skipped", "skip", smoke.get("reason", "smoke test skipped"))]
    checks: list[dict] = []
    if smoke.get("pid"):
        checks.append(check("smoke.launch", "pass", f"started {Path(smoke['command'][0]).name} (PID {smoke['pid']})", {"command": smoke["command"]}))
    else:
        checks.append(check("smoke.launch", "fail", f"process did not start: {smoke.get('reason')}"))
    if smoke.get("expect_exit"):
        ok = bool(smoke.get("exited") and smoke.get("exit_code") == 0)
        checks.append(check("smoke.exit", "pass" if ok else "fail", smoke.get("reason", ""), {"exit_code": smoke.get("exit_code")}))
    else:
        ok = bool(smoke.get("alive"))
        checks.append(check("smoke.alive", "pass" if ok else "fail", smoke.get("reason", "")))
        if smoke.get("window_detected"):
            titles = ", ".join(f"{w.get('title')!r} [{w.get('class')}]" for w in smoke.get("windows", [])[:2])
            checks.append(check("smoke.window", "pass", f"visible window detected: {titles}", {"windows": smoke.get("windows"), "primary": smoke.get("primary_window")}))
        elif ok:
            checks.append(check("smoke.window", "warn", "no visible top-level window detected (normal for tray-only or minimized startup)"))
        expected = smoke.get("expected_window_title")
        if expected:
            matched = bool(smoke.get("window_title_matched"))
            seen = ", ".join(repr(w.get("title")) for w in smoke.get("windows", [])[:5]) or "none"
            checks.append(
                check(
                    "smoke.window_title",
                    "pass" if matched else "fail",
                    f"expected window title containing {expected!r}" + (" matched" if matched else f"; visible windows: {seen}"),
                    {"expected": expected, "windows": smoke.get("windows", [])},
                )
            )
    cleanup_ok = bool(smoke.get("cleaned_up"))
    checks.append(check("smoke.cleanup", "pass" if cleanup_ok else "fail", "smoke process stopped cleanly" if cleanup_ok else "could not stop the smoke-test process"))
    return checks
