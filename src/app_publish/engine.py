"""Lifecycle execution: install/update, rollback, uninstall, status, build."""

from __future__ import annotations

import copy
import ctypes
import os
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

from . import __version__, processes, win_registry, win_shell
from .environment import Env
from .errors import (
    AppPublishError,
    EXIT_ELEVATION,
    EXIT_ERROR,
    EXIT_OK,
    EXIT_RUNNING,
    EXIT_VERIFY,
)
from .lock import AppLock, lock_holder
from .manifest import Manifest
from .planning import (
    Context,
    arp_values_from_state,
    compare_shortcut,
    compute_install_plan,
    elevation_reasons,
    expanded_hooks,
    expand_launch_args,
    firewall_rule_mismatches,
    integration_changed,
    installed_files_intact,
    make_state,
    public_plan,
    snapshot_state,
    tokens_for,
    _data_equal,
)
from .state import (
    check_owned_dir,
    delete_state,
    directory_resembles_install,
    load_state,
    read_marker,
    remove_owned_tree,
    save_state,
    state_path,
    write_marker,
)
from .uninstaller import write_uninstaller
from .util import expand_tokens, format_bytes, now_iso, same_win_path, sha256_file, tail, today_stamp
from .verification import passed, payload_checks, summarize, verify_installed


def _result(command: str) -> dict:
    return {"schema": 1, "tool": "app-publish", "tool_version": __version__, "command": command, "ok": True, "exit_code": EXIT_OK}


def _step(steps: list[dict], sid: str, status: str = "done", **detail: Any) -> None:
    item: dict = {"id": sid, "status": status}
    if detail:
        item["detail"] = detail
    steps.append(item)


def elevation_needed_for(manifest: Manifest, env: Env, state: dict | None, command: str) -> list[str]:
    if command in ("install", "update", "plan"):
        reasons = elevation_reasons(manifest, env, state, "plan" if command == "plan" else "install")
    elif command == "rollback":
        reasons = elevation_reasons(manifest, env, state, "rollback")
    elif command == "uninstall":
        reasons = elevation_reasons(manifest, env, state, "uninstall")
    else:
        reasons = []
    return reasons


# --------------------------------------------------------------------------
# hooks
# --------------------------------------------------------------------------

def run_hook_record(ctx: Context, hook: dict, *, app_dir: Path | None = None) -> dict:
    run = list(hook["run"])
    tokens = tokens_for(ctx)
    wd = app_dir or ctx.app_dir
    cwd = wd if wd.is_dir() else (ctx.manifest.source_root if ctx.manifest.source_root.is_dir() else Path(os.environ.get("TEMP", ".")))
    env = os.environ.copy()
    env.update(
        {
            "APP_PUBLISH_ID": ctx.manifest.id,
            "APP_PUBLISH_VERSION": ctx.version,
            "APP_PUBLISH_APP_DIR": str(ctx.app_dir),
            "APP_PUBLISH_STATE_DIR": str(ctx.env.state_root),
        }
    )
    timeout = float(hook.get("timeout_secs") or 120)
    try:
        proc = subprocess.run(
            run,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise AppPublishError(
            f"hook command not found: {run[0]}",
            code="hook_failed",
            exit_code=EXIT_ERROR,
            details={"hook": hook.get("on"), "run": run},
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise AppPublishError(
            f"hook timed out after {timeout:g}s: {' '.join(run[:2])}",
            code="hook_failed",
            exit_code=EXIT_ERROR,
            details={"hook": hook.get("on"), "run": run, "timeout_secs": timeout},
        ) from exc
    except OSError as exc:
        raise AppPublishError(
            f"hook could not start: {exc}",
            code="hook_failed",
            exit_code=EXIT_ERROR,
            details={"hook": hook.get("on"), "run": run},
        ) from exc
    record = {
        "on": hook.get("on"),
        "command": run,
        "returncode": proc.returncode,
        "stdout": tail(proc.stdout, 1200),
        "stderr": tail(proc.stderr, 1200),
    }
    if proc.returncode != 0:
        raise AppPublishError(
            f"hook failed ({hook.get('on')}): exit code {proc.returncode}",
            code="hook_failed",
            exit_code=EXIT_ERROR,
            details=record,
        )
    return record


def _run_hooks(
    ctx: Context,
    hooks: list[dict],
    *,
    steps: list[dict],
    elevated_allowed: bool,
    pending: list[dict],
    warnings: list[str],
    app_dir: Path | None = None,
) -> list[dict]:
    records: list[dict] = []
    for hook in hooks:
        label = f"hook:{hook.get('on')}"
        if hook.get("elevated") and not elevated_allowed:
            pending.append({"id": "hook", "title": f"Elevated {hook.get('on')} hook: " + " ".join(hook["run"][:2])})
            warnings.append(f"elevated hook skipped until --elevate: {' '.join(hook['run'][:2])}")
            _step(steps, label, "skipped", reason="elevation required", run=hook["run"])
            continue
        rec = run_hook_record(ctx, hook, app_dir=app_dir)
        records.append(rec)
        _step(steps, label, "done", **rec)
    return records


# --------------------------------------------------------------------------
# shell / registry / path / firewall writers
# --------------------------------------------------------------------------

def _write_shortcuts(shortcuts: list[dict], steps: list[dict]) -> list[str]:
    written: list[str] = []
    for sc in shortcuts:
        try:
            win_shell.shortcut_write(
                Path(sc["path"]),
                target=sc["target"],
                arguments=sc.get("arguments", ""),
                working_dir=sc.get("working_dir", ""),
                description=sc.get("description", ""),
                icon_location=sc.get("icon_location", ""),
                aumid=sc.get("aumid"),
                window_style=int(sc.get("window_style", 1)),
            )
        except AppPublishError as exc:
            raise AppPublishError(
                f"could not write shortcut {sc['path']}: {exc.message}",
                code="shortcut_failed",
                exit_code=EXIT_ERROR,
                details={"shortcut": sc, "error": exc.to_dict()},
            ) from exc
        written.append(sc["path"])
        _step(steps, f"shortcut.write:{sc.get('kind', 'shortcut')}", "done", path=sc["path"])
    if written:
        try:
            win_shell.shell_notify()
        except AppPublishError:
            pass
    return written


def _delete_shortcuts(paths: list[str], steps: list[dict]) -> list[str]:
    deleted: list[str] = []
    for raw in paths:
        try:
            if win_shell.shortcut_delete(Path(raw)):
                deleted.append(raw)
        except AppPublishError as exc:
            raise AppPublishError(
                f"could not remove shortcut {raw}: {exc.message}",
                code="shortcut_remove_failed",
                exit_code=EXIT_ERROR,
                details={"path": raw},
            ) from exc
    if deleted:
        try:
            win_shell.shell_notify()
        except AppPublishError:
            pass
        _step(steps, "shortcut.remove", "done", removed=deleted)
    return deleted


def _write_arp(state: dict, steps: list[dict]) -> None:
    hive = state["shell"]["uninstall_key"]["hive"]
    key = state["shell"]["uninstall_key"]["key"]
    try:
        win_registry.delete_tree(hive, key)
        for val in arp_values_from_state(state):
            win_registry.write_value(hive, key, val["name"], val["data"], val["type"])
    except AppPublishError as exc:
        raise AppPublishError(f"could not write Apps & Features entry: {exc.message}", code="arp_write_failed", exit_code=exc.exit_code, details=exc.details) from exc
    _step(steps, "arp.write", "done", hive=hive, key=key)


def _apply_registry(entries: list[dict], steps: list[dict]) -> None:
    for entry in entries:
        win_registry.write_value(entry["hive"], entry["full_key"], entry["value"], entry["data"], entry["type"])
        _step(steps, "registry.write", "done", hive=entry["hive"], key=entry["full_key"], value=entry["value"])
    if entries:
        _step(steps, "registry.write.done", "done", count=len(entries))


def _remove_registry(entries: list[dict], steps: list[dict]) -> None:
    if not entries:
        return
    targets: list[tuple[str, str, str]] = []
    for e in entries:
        targets.append((e["hive"], e["full_key"], e["value"]))
    for hive, key, value in targets:
        win_registry.delete_value(hive, key, value)
    keys = sorted({(e["hive"], e["full_key"]) for e in entries}, key=lambda x: len(x[1]), reverse=True)
    pruned: list[str] = []
    for hive, key in keys:
        if win_registry.prune_if_empty(hive, key):
            pruned.append(hive + "\\" + key)
    _step(steps, "registry.remove", "done", values=len(targets), keys_pruned=pruned)


def _broadcast_environment(ctx: Context) -> None:
    if ctx.env.sandbox is not None or os.name != "nt":
        return
    try:
        result = ctypes.c_size_t(0)
        ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000, ctypes.byref(result))
    except Exception:
        pass


def _apply_path_add(ctx: Context, state: dict, steps: list[dict]) -> bool:
    info = state.get("path")
    if not info:
        return False
    env_hive, env_key = ctx.env.environment_key()
    entries, rtype = win_registry.get_path_entries(env_hive, env_key)
    entry = info["entry"].rstrip("\\/")
    if any(e.strip().rstrip("\\/").lower() == entry.lower() for e in entries):
        return False
    entries.append(entry)
    win_registry.set_path_entries(env_hive, env_key, entries, rtype)
    _broadcast_environment(ctx)
    _step(steps, "path.add", "done", entry=entry)
    return True


def _apply_path_remove(ctx: Context, path_info: dict | None, steps: list[dict]) -> bool:
    if not path_info:
        return False
    env_hive, env_key = ctx.env.environment_key()
    entries, rtype = win_registry.get_path_entries(env_hive, env_key)
    entry = str(path_info["entry"]).rstrip("\\/").lower()
    kept = [e for e in entries if e.strip().rstrip("\\/").lower() != entry]
    if len(kept) == len(entries):
        return False
    win_registry.set_path_entries(env_hive, env_key, kept, rtype)
    _broadcast_environment(ctx)
    _step(steps, "path.remove", "done", entry=path_info["entry"])
    return True


def _firewall_rules_payload(state: dict) -> list[dict]:
    return [
        {
            "name": r["name"],
            "display_name": r.get("display_name") or r["name"],
            "direction": r["direction"],
            "action": r["action"],
            "protocol": r["protocol"],
            "ports": list(r["ports"]),
            "profile": r["profile"],
            "description": r["description"],
        }
        for r in state["firewall"]["rules"]
    ]


# --------------------------------------------------------------------------
# stop app, staging, swap
# --------------------------------------------------------------------------

def stop_running(
    ctx: Context,
    state: dict | None,
    *,
    force: bool,
    quit_timeout: float | None = None,
    steps: list[dict] | None = None,
) -> dict:
    install_root = Path(state["install"]["dir"]) if state else ctx.app_root
    procs = processes.pids_under(install_root)
    info: dict = {"found": [p.to_dict() for p in procs], "quit_attempted": False, "terminated": [], "remaining": []}
    if not procs:
        if steps is not None:
            _step(steps, "quit", "skipped", reason="not running")
        return info
    exe = (Path(state["install"]["app_dir"]) / state["payload"]["launch"][0]) if state else ctx.app_dir / ctx.manifest.launch[0]
    if state and state.get("quit"):
        qargs = list(state["quit"].get("args") or [])
        state_timeout = float(state["quit"].get("timeout_secs") or 8)
    else:
        qargs = list(ctx.manifest.quit_args or [])
        state_timeout = ctx.manifest.quit_timeout_secs
    timeout = float(quit_timeout) if quit_timeout is not None else state_timeout
    pids = [p["pid"] for p in info["found"]]
    if qargs and exe.is_file():
        info["quit_attempted"] = True
        try:
            subprocess.run(
                [str(exe), *qargs],
                cwd=str(exe.parent),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=min(10.0, max(timeout, 2.0)),
            )
        except Exception:
            pass
        remaining = processes.wait_for_exit(pids, timeout)
    else:
        remaining = pids
    info["remaining"] = remaining
    if remaining and force:
        for pid in list(remaining):
            if processes.terminate(pid):
                info["terminated"].append(pid)
        info["remaining"] = processes.wait_for_exit(list(remaining), 4.0)
    if info["remaining"]:
        remaining_txt = ", ".join(str(p) for p in info["remaining"])
        msg = f"{ctx.manifest.name} is still running (PID {remaining_txt})"
        if not force:
            msg += "; close/quit it, or pass --force to terminate processes inside this install directory"
        raise AppPublishError(
            msg,
            code="app_running",
            exit_code=EXIT_RUNNING,
            details=info,
            hints=["Declare [app] quit = [\"--quit\"] so updates can request a graceful exit."],
        )
    if steps is not None:
        _step(steps, "quit", "done", **info)
    return info


def _stage_payload(ctx: Context, token: str) -> tuple[Path, list[dict]]:
    stage = ctx.staging_dir / f"stage-{uuid.uuid4().hex}"
    records: list[dict] = []
    try:
        stage.mkdir(parents=True, exist_ok=False)
        for f in ctx.payload:
            dest = stage / Path(*f.dest.split("/"))
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f.source, dest)
            if dest.stat().st_size != f.size or sha256_file(dest) != f.sha256:
                raise AppPublishError(f"staged file failed its hash check: {f.dest}", code="stage_hash_mismatch", details={"dest": f.dest, "source": str(f.source)})
            records.append({"path": f.dest, "sha256": f.sha256, "size": f.size})
        write_marker(stage, ctx.manifest.id, token, ctx.version)
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        _cleanup_empty_dirs(ctx)
        raise
    return stage, records


def _cleanup_empty_dirs(ctx: Context) -> None:
    try:
        if ctx.staging_dir.is_dir() and not any(ctx.staging_dir.iterdir()):
            ctx.staging_dir.rmdir()
        if ctx.app_root.is_dir() and not any(ctx.app_root.iterdir()):
            ctx.app_root.rmdir()
    except OSError:
        pass


def _swap_in(ctx: Context, stage_dir: Path) -> None:
    env = ctx.env
    app_dir = ctx.app_dir
    prev_dir = ctx.prev_dir
    try:
        if prev_dir.exists():
            check_owned_dir(env, ctx.manifest.id, prev_dir)
            shutil.rmtree(prev_dir)
        if app_dir.exists():
            check_owned_dir(env, ctx.manifest.id, app_dir)
            try:
                os.rename(app_dir, prev_dir)
            except OSError as exc:
                raise AppPublishError(
                    f"could not move the current install aside (files may still be locked): {exc}",
                    code="replace_blocked",
                    exit_code=EXIT_RUNNING,
                    details={"app_dir": str(app_dir), "winerror": getattr(exc, "winerror", None), "error": str(exc)},
                    hints=["Verify the app is fully quit and no shell/AV is holding a file, then retry."],
                ) from exc
        try:
            os.rename(stage_dir, app_dir)
        except OSError as exc:
            if prev_dir.exists() and not app_dir.exists():
                try:
                    os.rename(prev_dir, app_dir)
                except OSError:
                    pass
            raise AppPublishError(
                f"could not move staged files into place: {exc}",
                code="swap_failed",
                exit_code=EXIT_ERROR,
                details={"app_dir": str(app_dir), "winerror": getattr(exc, "winerror", None), "error": str(exc)},
            ) from exc
    finally:
        _cleanup_empty_dirs(ctx)


# --------------------------------------------------------------------------
# install / update
# --------------------------------------------------------------------------

def _apply_install_integrations(
    ctx: Context,
    env: Env,
    state: dict | None,
    plan: dict,
    *,
    need_payload: bool,
    token: str,
    previous_snapshot: dict | None,
    installed_at: str,
    installed_date: str,
    elevated_allowed: bool,
    skip_elevated: bool,
    steps: list[dict],
    warnings: list[str],
    pending: list[dict],
) -> dict:
    new_state = make_state(ctx, token=token, previous=previous_snapshot, installed_at=installed_at, installed_date=installed_date)
    try:
        if need_payload:
            save_state(env, ctx.manifest.id, new_state)
        integ = plan["integrations"]

        # ---- integrations ------------------------------------------------
        if integ["shortcuts_write"]:
            _write_shortcuts(integ["shortcuts_write"], steps)
        if integ["shortcuts_remove"]:
            _delete_shortcuts(integ["shortcuts_remove"], steps)

        if integ["uninstaller_write"]:
            write_uninstaller(new_state, env)
            new_state["shell"]["uninstaller_sha256"] = sha256_file(Path(new_state["shell"]["uninstaller"]))
            _step(steps, "uninstaller.write", "done", path=new_state["shell"]["uninstaller"])
        elif state is not None:
            new_state["shell"]["uninstaller_sha256"] = state["shell"].get("uninstaller_sha256")

        if integ["arp_remove_key"]:
            old = integ["arp_remove_key"]
            win_registry.delete_tree(old["hive"], old["key"])
        if integ["arp_write"]:
            _write_arp(new_state, steps)

        if integ["registry_write"]:
            _apply_registry(integ["registry_write"], steps)
        if integ["registry_remove"]:
            _remove_registry(integ["registry_remove"], steps)

        if integ["path_add"]:
            _apply_path_add(ctx, new_state, steps)
        if integ["path_remove"] and state is not None:
            _apply_path_remove(ctx, state.get("path"), steps)

        if integ["firewall_write"] or integ["firewall_remove"]:
            if skip_elevated or not elevated_allowed or env.sandbox is not None:
                pending.append(
                    {
                        "id": "firewall",
                        "title": "Apply firewall rules" if integ["firewall_write"] else "Remove stale firewall rules",
                        "rules": [r["name"] for r in new_state["firewall"]["rules"]] if integ["firewall_write"] else [],
                        "remove": integ["firewall_remove"],
                    }
                )
                warnings.append("firewall step pending: run again with --elevate" + (" (sandbox mode never touches the real firewall)" if env.sandbox is not None else ""))
                _step(steps, "firewall", "skipped", reason="elevation required or sandbox")
            else:
                exe = Path(new_state["install"]["app_dir"]) / new_state["payload"]["launch"][0]
                if integ["firewall_write"]:
                    res = win_shell.firewall_ensure(exe, _firewall_rules_payload(new_state))
                    if res.get("removed_block_rules"):
                        warnings.append("removed blocking firewall rule(s): " + ", ".join(str(x) for x in res["removed_block_rules"]))
                    _step(steps, "firewall.ensure", "done", **res)
                if integ["firewall_remove"]:
                    removed = win_shell.firewall_remove(integ["firewall_remove"])
                    _step(steps, "firewall.remove", "done", removed=removed)

        # persist state before hooks so failures leave a consistent install
        new_state["pending_elevated"] = pending
        new_state["updated_at"] = now_iso()
        save_state(env, ctx.manifest.id, new_state)
    except AppPublishError as exc:
        applied = [s["id"] for s in steps if s.get("status") == "done"]
        partial = bool(applied) or need_payload
        if partial:
            details = dict(exc.details)
            details["partial"] = True
            details["applied"] = applied
            details["steps"] = list(steps)
            details["state_saved"] = state_path(env, ctx.manifest.id).exists()
            hints = list(exc.hints)
            hint = "Some changes were already applied; re-run install/update to reconcile the remaining steps."
            if hint not in hints:
                hints.append(hint)
            raise AppPublishError(exc.message, code=exc.code, exit_code=exc.exit_code, details=details, hints=hints) from exc
        raise
    return new_state


def execute_install(ctx: Context, env: Env, *, command: str, args: Any) -> dict:
    dry_run = bool(getattr(args, "dry_run", False))
    force = bool(getattr(args, "force", False))
    force_reinstall = bool(getattr(args, "force_reinstall", False))
    skip_elevated_flag = bool(getattr(args, "skip_elevated", False))
    no_verify = bool(getattr(args, "no_verify", False))
    launch_after = bool(getattr(args, "launch", False))
    quit_timeout = getattr(args, "quit_timeout", None)

    state = load_state(env, ctx.manifest.id)
    plan = compute_install_plan(ctx, state, command=command, force=force, force_reinstall=force_reinstall)

    if dry_run:
        result = _result(command)
        result.update(public_plan(plan))
        result["dry_run"] = True
        result["app"] = {"id": ctx.manifest.id, "name": ctx.manifest.name, "publisher": ctx.manifest.publisher, "kind": ctx.manifest.kind, "version": ctx.version, "installed_version": plan["installed_version"]}
        result["environment"] = env.describe()
        return result

    def _precondition(p: dict) -> None:
        if p["blockers"]:
            b = p["blockers"][0]
            raise AppPublishError(b["message"], code=b["code"], exit_code=b.get("exit_code", EXIT_ERROR), details={"blockers": p["blockers"]}, hints=b.get("hints"))
        if p["needs_elevation"] and not env.is_admin and not skip_elevated_flag:
            raise AppPublishError(
                "elevated steps are required: " + ", ".join(p["elevation_reasons"]),
                code="elevation_required",
                exit_code=EXIT_ELEVATION,
                details={"reasons": p["elevation_reasons"], "needs_elevation": True},
                hints=[
                    "Re-run with --elevate (uses gsudo, i.e. a normal UAC prompt).",
                    "Or pass --skip-elevated to apply only per-user steps and leave elevated steps pending.",
                ],
            )

    _precondition(plan)

    with AppLock(env, ctx.manifest.id, command):
        state = load_state(env, ctx.manifest.id)
        plan = compute_install_plan(ctx, state, command=command, force=force, force_reinstall=force_reinstall)
        _precondition(plan)

        steps: list[dict] = []
        warnings = list(plan["warnings"])
        pending: list[dict] = []
        skip_elevated = bool(plan["needs_elevation"] and not env.is_admin)
        elevated_allowed = bool(env.is_admin)

        result = _result(command)
        result["app"] = {
            "id": ctx.manifest.id,
            "name": ctx.manifest.name,
            "publisher": ctx.manifest.publisher,
            "kind": ctx.manifest.kind,
            "version": ctx.version,
        }
        result["environment"] = env.describe()

        if not plan["changed"]:
            result.update(
                {
                    "changed": False,
                    "dry_run": False,
                    "version": ctx.version,
                    "previous_version": None,
                    "install_dir": str(ctx.app_root),
                    "app_dir": str(ctx.app_dir),
                    "shortcuts": [s["path"] for s in state["shell"].get("shortcuts", [])] if state else [],
                    "uninstaller": state["shell"]["uninstaller"] if state else None,
                    "noop": True,
                    "message": "already installed and current; nothing to do",
                    "steps": [],
                    "warnings": warnings,
                    "pending_elevated": [],
                }
            )
            if not no_verify and state:
                ver = verify_installed(ctx, state, smoke=False)
                result["verification"] = ver
                if not ver["ok"]:
                    result["ok"] = False
                    result["exit_code"] = EXIT_VERIFY
                    result["error"] = {
                        "code": "verification_failed",
                        "message": f"{sum(1 for c in ver['checks'] if c['status'] == 'fail')} verification check(s) failed",
                        "details": {"failed": [c["id"] for c in ver["checks"] if c["status"] == "fail"]},
                    }
            return result

        need_payload = bool(plan["need_payload"])
        previous_version = state["app"]["version"] if (state is not None and need_payload) else None
        if need_payload:
            previous_snapshot = snapshot_state(state) if state is not None else None
            installed_at = state["install"]["installed_at"] if state else now_iso()
            installed_date = state["install"]["installed_date"] if state else today_stamp()
            token = uuid.uuid4().hex

            stop_running(ctx, state, force=force, quit_timeout=quit_timeout, steps=steps)

            stage_dir, _records = _stage_payload(ctx, token)
            _step(steps, "stage", "done", files=len(ctx.payload), bytes=sum(f.size for f in ctx.payload))
            preflight = payload_checks(ctx, ctx.version, _resolve_dir(stage_dir), check_source_icon=True)
            if not passed(preflight):
                shutil.rmtree(stage_dir, ignore_errors=True)
                _cleanup_empty_dirs(ctx)
                raise AppPublishError(
                    "preflight verification failed; nothing was changed in the install directory",
                    code="preflight_failed",
                    exit_code=EXIT_VERIFY,
                    details={"checks": [c for c in preflight if c["status"] == "fail"]},
                )
            if state is not None:
                pre_hooks = expanded_hooks(ctx).get("pre_update", [])
                try:
                    _run_hooks(ctx, pre_hooks, steps=steps, elevated_allowed=elevated_allowed and not skip_elevated, pending=pending, warnings=warnings)
                except AppPublishError:
                    shutil.rmtree(stage_dir, ignore_errors=True)
                    _cleanup_empty_dirs(ctx)
                    raise
            _swap_in(ctx, stage_dir)
            _step(steps, "swap", "done", app_dir=str(ctx.app_dir), previous_version=previous_version)
        else:
            previous_snapshot = state.get("previous") if state else None
            installed_at = state["install"]["installed_at"] if state else now_iso()
            installed_date = state["install"]["installed_date"] if state else today_stamp()
            token = state["install"]["marker_token"] if state else uuid.uuid4().hex

        new_state = _apply_install_integrations(
            ctx,
            env,
            state,
            plan,
            need_payload=need_payload,
            token=token,
            previous_snapshot=previous_snapshot,
            installed_at=installed_at,
            installed_date=installed_date,
            elevated_allowed=elevated_allowed,
            skip_elevated=skip_elevated,
            steps=steps,
            warnings=warnings,
            pending=pending,
        )

        if need_payload:
            post_hooks = expanded_hooks(ctx).get("post_install", [])
            _run_hooks(ctx, post_hooks, steps=steps, elevated_allowed=elevated_allowed and not skip_elevated, pending=pending, warnings=warnings)
            if pending:
                new_state["pending_elevated"] = pending
                save_state(env, ctx.manifest.id, new_state)

        result.update(
            {
                "changed": True,
                "dry_run": False,
                "version": ctx.version,
                "previous_version": previous_version,
                "install_dir": str(ctx.app_root),
                "app_dir": str(ctx.app_dir),
                "shortcuts": [s["path"] for s in new_state["shell"]["shortcuts"]],
                "uninstaller": new_state["shell"]["uninstaller"],
                "arp_key": new_state["shell"]["uninstall_key"],
                "steps": steps,
                "warnings": warnings,
                "pending_elevated": pending,
            }
        )

        if not no_verify:
            ver = verify_installed(ctx, new_state, smoke=False)
            result["verification"] = ver
            if not ver["ok"]:
                result["ok"] = False
                result["exit_code"] = EXIT_VERIFY
                result["error"] = {
                    "code": "verification_failed",
                    "message": f"{sum(1 for c in ver['checks'] if c['status'] == 'fail')} verification check(s) failed",
                    "details": {"failed": [c["id"] for c in ver["checks"] if c["status"] == "fail"]},
                    "hints": ["Fix the cause and re-run install, or run rollback if a previous version exists."],
                }
                return result

        if launch_after and result["ok"]:
            result["launched"] = _launch_installed(ctx, new_state)
        return result


def _resolve_dir(dir_path: Path):
    def resolve(rel: str) -> Path | None:
        p = dir_path / Path(*rel.split("/"))
        return p if p.is_file() else None

    return resolve


def _launch_installed(ctx: Context, state: dict) -> dict:
    exe = Path(state["install"]["app_dir"]) / state["payload"]["launch"][0]
    tokens = tokens_for(ctx)
    args = [expand_tokens(a, tokens) for a in list(state["payload"]["launch"][1:])]
    wd = expand_tokens(state["payload"].get("working_dir", "{appdir}"), tokens)
    cwd = Path(wd) if Path(wd).is_dir() else Path(state["install"]["app_dir"])
    flags = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    proc = subprocess.Popen([str(exe), *args], cwd=str(cwd), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags, close_fds=True)
    return {"pid": proc.pid, "command": [str(exe), *args]}


# --------------------------------------------------------------------------
# rollback
# --------------------------------------------------------------------------

def execute_rollback(ctx: Context, env: Env, *, args: Any) -> dict:
    dry_run = bool(getattr(args, "dry_run", False))
    force = bool(getattr(args, "force", False))
    skip_elevated_flag = bool(getattr(args, "skip_elevated", False))
    no_verify = bool(getattr(args, "no_verify", False))
    quit_timeout = getattr(args, "quit_timeout", None)

    state = load_state(env, ctx.manifest.id)
    if state is None:
        raise AppPublishError("app is not installed; nothing to roll back", code="not_installed", exit_code=EXIT_ERROR)
    prev = state.get("previous")
    if not prev or not ctx.prev_dir.exists() or not ctx.app_dir.exists():
        raise AppPublishError(
            "no previous version is available to roll back to",
            code="no_previous_version",
            exit_code=EXIT_ERROR,
            details={"previous_present": bool(prev), "previous_dir": str(ctx.prev_dir)},
            hints=["A previous version is kept after an update; a fresh install has none."],
        )
    reasons = elevation_reasons(ctx.manifest, env, state, "rollback")
    needs = bool(reasons) and not env.is_admin
    running = [p.to_dict() for p in processes.pids_under(state["install"]["dir"])]

    if dry_run:
        result = _result("rollback")
        actions = []
        if running:
            actions.append({"id": "quit", "kind": "process", "title": "Quit running app", "elevation": "user", "details": {"processes": running}})
        actions.append({"id": "swap", "kind": "swap", "title": f"Swap in previous version {prev['app']['version']} (keeping {state['app']['version']})", "elevation": "user", "details": {"from": str(ctx.prev_dir), "to": str(ctx.app_dir)}})
        actions.append({"id": "integrations", "kind": "shell", "title": "Restore shortcuts, Apps & Features values, registry and PATH for the previous version", "elevation": "user", "details": {}})
        if prev.get("firewall", {}).get("rules") or state.get("firewall", {}).get("rules"):
            actions.append({"id": "firewall", "kind": "firewall", "title": "Reconcile firewall rules", "elevation": "elevated", "details": {}})
        result.update(
            {
                "app": {"id": ctx.manifest.id, "name": ctx.manifest.name, "version": ctx.version},
                "dry_run": True,
                "changed": True,
                "from_version": state["app"]["version"],
                "to_version": prev["app"]["version"],
                "actions": actions,
                "needs_elevation": needs,
                "elevation_reasons": reasons,
                "running_processes": running,
                "environment": env.describe(),
            }
        )
        return result

    if needs and not skip_elevated_flag:
        raise AppPublishError(
            "elevated steps are required to roll back: " + ", ".join(reasons),
            code="elevation_required",
            exit_code=EXIT_ELEVATION,
            details={"reasons": reasons},
            hints=["Re-run with --elevate."],
        )
    if env.scope == "machine" and not env.is_admin:
        raise AppPublishError("machine-scope rollback requires elevation", code="elevation_required", exit_code=EXIT_ELEVATION, details={"reasons": reasons})

    with AppLock(env, ctx.manifest.id, "rollback"):
        state = load_state(env, ctx.manifest.id)
        if state is None or not state.get("previous") or not ctx.prev_dir.exists() or not ctx.app_dir.exists():
            raise AppPublishError("rollback preconditions changed while waiting for the lock", code="rollback_unavailable", exit_code=EXIT_ERROR)
        prev = state["previous"]
        steps: list[dict] = []
        warnings = list(ctx.warnings)
        pending: list[dict] = []
        skip_elevated = bool(needs and not env.is_admin)

        stop_running(ctx, state, force=force, quit_timeout=quit_timeout, steps=steps)

        # swap app_dir <-> prev_dir through staging
        ctx.staging_dir.mkdir(parents=True, exist_ok=True)
        temp = ctx.staging_dir / f"rollback-{uuid.uuid4().hex}"
        try:
            os.rename(ctx.app_dir, temp)
        except OSError as exc:
            raise AppPublishError(f"could not move current version aside: {exc}", code="replace_blocked", exit_code=EXIT_RUNNING, details={"app_dir": str(ctx.app_dir), "error": str(exc)}) from exc
        try:
            os.rename(ctx.prev_dir, ctx.app_dir)
        except OSError as exc:
            try:
                os.rename(temp, ctx.app_dir)
            except OSError:
                pass
            raise AppPublishError(f"could not move previous version into place: {exc}", code="swap_failed", exit_code=EXIT_ERROR, details={"error": str(exc)}) from exc
        try:
            os.rename(temp, ctx.prev_dir)
        except OSError as exc:
            warnings.append(f"previous dir rename after rollback failed: {exc}")
        try:
            if ctx.staging_dir.is_dir() and not any(ctx.staging_dir.iterdir()):
                ctx.staging_dir.rmdir()
        except OSError:
            pass
        _step(steps, "swap", "done", from_version=state["app"]["version"], to_version=prev["app"]["version"])

        current_shortcuts = [s["path"] for s in state["shell"].get("shortcuts", [])]
        target_shortcuts = prev["shell"].get("shortcuts", [])
        target_paths = {s["path"] for s in target_shortcuts}
        if target_shortcuts:
            _write_shortcuts(target_shortcuts, steps)
        stale = [p for p in current_shortcuts if p not in target_paths]
        if stale:
            _delete_shortcuts(stale, steps)

        target = copy.deepcopy(prev)
        target["previous"] = snapshot_state(state)
        target["updated_at"] = now_iso()
        target["pending_elevated"] = []

        write_uninstaller(target, env)
        target["shell"]["uninstaller_sha256"] = sha256_file(Path(target["shell"]["uninstaller"]))
        _step(steps, "uninstaller.write", "done", path=target["shell"]["uninstaller"])

        if state["shell"]["uninstall_key"] != target["shell"]["uninstall_key"]:
            win_registry.delete_tree(state["shell"]["uninstall_key"]["hive"], state["shell"]["uninstall_key"]["key"])
        _write_arp(target, steps)

        target_reg_ids = {(e["hive"], e["full_key"], e["value"]) for e in target.get("registry", [])}
        stale_reg = [e for e in state.get("registry", []) if (e["hive"], e["full_key"], e["value"]) not in target_reg_ids]
        if target.get("registry"):
            _apply_registry(target["registry"], steps)
        if stale_reg:
            _remove_registry(stale_reg, steps)

        if target.get("path"):
            _apply_path_add(ctx, target, steps)
        elif state.get("path"):
            _apply_path_remove(ctx, state.get("path"), steps)

        current_fw_names = {r["name"] for r in state.get("firewall", {}).get("rules", [])}
        target_fw = target.get("firewall", {}).get("rules", [])
        target_fw_names = {r["name"] for r in target_fw}
        to_remove_fw = sorted(current_fw_names - target_fw_names)
        if target_fw or to_remove_fw:
            if skip_elevated or env.sandbox is not None or not env.is_admin:
                pending.append({"id": "firewall", "title": "Reconcile firewall rules for rolled-back version", "rules": [r["name"] for r in target_fw], "remove": to_remove_fw})
                warnings.append("firewall reconciliation pending elevation")
                _step(steps, "firewall", "skipped", reason="elevation required or sandbox")
            else:
                if target_fw:
                    exe = Path(target["install"]["app_dir"]) / target["payload"]["launch"][0]
                    res = win_shell.firewall_ensure(exe, _firewall_rules_payload(target))
                    _step(steps, "firewall.ensure", "done", **res)
                if to_remove_fw:
                    removed = win_shell.firewall_remove(to_remove_fw)
                    _step(steps, "firewall.remove", "done", removed=removed)

        target["pending_elevated"] = pending
        save_state(env, ctx.manifest.id, target)

        result = _result("rollback")
        result.update(
            {
                "app": {"id": ctx.manifest.id, "name": ctx.manifest.name, "publisher": ctx.manifest.publisher, "kind": ctx.manifest.kind, "version": target["app"]["version"]},
                "changed": True,
                "dry_run": False,
                "environment": env.describe(),
                "from_version": state["app"]["version"],
                "to_version": target["app"]["version"],
                "version": target["app"]["version"],
                "install_dir": str(ctx.app_root),
                "app_dir": str(ctx.app_dir),
                "shortcuts": [s["path"] for s in target["shell"].get("shortcuts", [])],
                "steps": steps,
                "warnings": warnings,
                "pending_elevated": pending,
            }
        )
        if not no_verify:
            ver = verify_installed(ctx, target, smoke=False)
            result["verification"] = ver
            if not ver["ok"]:
                result["ok"] = False
                result["exit_code"] = EXIT_VERIFY
                result["error"] = {
                    "code": "verification_failed",
                    "message": f"{sum(1 for c in ver['checks'] if c['status'] == 'fail')} verification check(s) failed after rollback",
                    "details": {"failed": [c["id"] for c in ver["checks"] if c["status"] == "fail"]},
                }
        return result


# --------------------------------------------------------------------------
# uninstall
# --------------------------------------------------------------------------

def _safe_data_dir(path_text: str, env: Env) -> bool:
    p = Path(path_text).resolve()
    roots = [env.user_profile.resolve(), env.appdata.resolve(), env.local_appdata.resolve(), env.documents.resolve(), env.desktop.resolve()]
    if env.sandbox is not None:
        roots.append(env.sandbox.resolve())
    for root in roots:
        try:
            rel = p.relative_to(root)
        except ValueError:
            continue
        if len(rel.parts) >= 1:
            return True
    return False


def execute_uninstall(ctx: Context, env: Env, *, args: Any) -> dict:
    dry_run = bool(getattr(args, "dry_run", False))
    force = bool(getattr(args, "force", False))
    skip_elevated_flag = bool(getattr(args, "skip_elevated", False))
    quit_timeout = getattr(args, "quit_timeout", None)
    purge = bool(getattr(args, "purge", False))
    repair = bool(getattr(args, "repair", False))

    state = load_state(env, ctx.manifest.id)
    if state is None:
        result = _result("uninstall")
        result.update(
            {
                "app": {"id": ctx.manifest.id, "name": ctx.manifest.name, "version": ctx.version},
                "installed": False,
                "changed": False,
                "dry_run": dry_run,
                "warnings": ["app is not installed; nothing to uninstall"],
                "environment": env.describe(),
            }
        )
        return result

    reasons = elevation_reasons(ctx.manifest, env, state, "uninstall")
    needs = bool(reasons) and not env.is_admin
    running = [p.to_dict() for p in processes.pids_under(state["install"]["dir"])] if Path(state["install"]["dir"]).exists() else []

    if dry_run:
        actions = []
        if running:
            actions.append({"id": "quit", "kind": "process", "title": "Quit running app", "elevation": "user", "details": {"processes": running}})
        actions.extend(
            [
                {"id": "hooks.pre_uninstall", "kind": "hook", "title": "Run pre_uninstall hooks", "elevation": "user", "details": {}},
                {"id": "files.remove", "kind": "files", "title": f"Remove install directory {state['install']['dir']}", "elevation": "user", "details": {}},
                {"id": "shell.remove", "kind": "shell", "title": f"Remove {len(state['shell'].get('shortcuts', []))} shortcut(s), Apps & Features entry, registry values and PATH entry", "elevation": "user", "details": {}},
            ]
        )
        if state.get("firewall", {}).get("rules"):
            actions.append({"id": "firewall.remove", "kind": "firewall", "title": "Remove firewall rules", "elevation": "elevated", "details": {"rules": [r["name"] for r in state["firewall"]["rules"]]}})
        if purge and state.get("data_dirs"):
            actions.append({"id": "data.purge", "kind": "files", "title": "Purge declared data directories", "elevation": "user", "details": {"data_dirs": state["data_dirs"]}})
        actions.append({"id": "uninstaller.remove", "kind": "files", "title": "Remove generated uninstaller and install state", "elevation": "user", "details": {}})
        result = _result("uninstall")
        result.update(
            {
                "app": {"id": ctx.manifest.id, "name": ctx.manifest.name, "version": ctx.version},
                "dry_run": True,
                "installed": True,
                "installed_version": state["app"]["version"],
                "changed": True,
                "actions": actions,
                "needs_elevation": needs,
                "elevation_reasons": reasons,
                "running_processes": running,
                "preserved_data_dirs": [] if purge else state.get("data_dirs", []),
                "environment": env.describe(),
            }
        )
        return result

    skip_elevated = False
    if needs and not skip_elevated_flag:
        raise AppPublishError(
            "elevated steps are required to uninstall: " + ", ".join(reasons),
            code="elevation_required",
            exit_code=EXIT_ELEVATION,
            details={"reasons": reasons},
            hints=["Re-run with --elevate (normal UAC via gsudo).", "Or pass --skip-elevated to remove only per-user pieces."],
        )
    if needs and skip_elevated_flag:
        skip_elevated = True
    if env.scope == "machine" and not env.is_admin:
        # machine-scope files cannot be removed without elevation
        if not skip_elevated_flag:
            raise AppPublishError("machine-scope uninstall requires elevation", code="elevation_required", exit_code=EXIT_ELEVATION, details={"reasons": reasons})
        state = state  # still return a clear failure below when we cannot delete files
    with AppLock(env, ctx.manifest.id, "uninstall"):
        state = load_state(env, ctx.manifest.id)
        if state is None:
            result = _result("uninstall")
            result.update({"app": {"id": ctx.manifest.id, "name": ctx.manifest.name, "version": ctx.version}, "installed": False, "changed": False, "dry_run": False, "warnings": ["app was already uninstalled"]})
            return result
        steps: list[dict] = []
        warnings = list(ctx.warnings)
        pending: list[dict] = []
        elevated_allowed = bool(env.is_admin)
        install_root = Path(state["install"]["dir"])

        stop_running(ctx, state, force=force, quit_timeout=quit_timeout, steps=steps)

        pre_hooks = state.get("hooks", {}).get("pre_uninstall", [])
        if pre_hooks:
            _run_hooks(ctx, pre_hooks, steps=steps, elevated_allowed=elevated_allowed and not skip_elevated, pending=pending, warnings=warnings)

        removed: dict = {
            "files": None,
            "shortcuts": [],
            "arp": None,
            "registry_values": 0,
            "firewall_rules": [],
            "path_entry": None,
            "data_dirs": [],
            "uninstaller": None,
            "state": None,
        }

        # ---- files first; if they cannot be removed, keep the integration so the app stays uninstallable
        if not same_win_path(install_root, ctx.app_root):
            raise AppPublishError(
                f"recorded install directory does not match this environment: {install_root} vs {ctx.app_root}",
                code="ownership_violation",
                exit_code=EXIT_ERROR,
                details={"recorded": str(install_root), "expected": str(ctx.app_root)},
            )
        if install_root.exists():
            markers_ok = False
            for d in (ctx.app_dir, ctx.prev_dir):
                if d.exists():
                    try:
                        check_owned_dir(env, ctx.manifest.id, d)
                        markers_ok = True
                        break
                    except AppPublishError as exc:
                        if exc.code == "ownership_violation":
                            continue
                        raise
            if not markers_ok:
                if directory_resembles_install(install_root, state):
                    warnings.append(f"install directory had no ownership marker; contents match recorded state, repairing: {install_root}")
                    _step(steps, "ownership.repair", "done", dir=str(install_root), reason="matched recorded state")
                elif repair:
                    warnings.append(f"--repair: removing unmarked install directory {install_root}")
                    _step(steps, "ownership.repair", "done", dir=str(install_root), reason="--repair")
                else:
                    raise AppPublishError(
                        f"refusing to delete install directory without an ownership marker: {install_root}",
                        code="ownership_violation",
                        exit_code=EXIT_ERROR,
                        details={"dir": str(install_root), "repairable": directory_resembles_install(install_root, state)},
                        hints=[
                            "Leftover from a failed uninstall? Re-run uninstall to retry, or pass --repair to remove the unmarked recorded install directory.",
                        ],
                    )
            try:
                remove_owned_tree(install_root)
            except OSError as exc:
                marker_present = any((d / ".app-publish.json").exists() for d in (ctx.app_dir, ctx.prev_dir) if d.exists())
                raise AppPublishError(
                    f"could not remove install directory (file locked or access denied?): {exc}",
                    code="files_locked",
                    exit_code=EXIT_RUNNING,
                    details={
                        "dir": str(install_root),
                        "path": getattr(exc, "filename", None),
                        "error": str(exc),
                        "marker_preserved": marker_present,
                        "remaining": sorted(p.name for p in install_root.iterdir()) if install_root.is_dir() else [],
                    },
                    hints=[
                        "Make sure the app is closed (including an elevated instance) and retry uninstall.",
                        "The ownership marker was kept, so this uninstall can be retried and install/update remain usable.",
                    ],
                ) from exc
            removed["files"] = str(install_root)
            _step(steps, "files.remove", "done", dir=str(install_root))

        # ---- shortcuts ---------------------------------------------------
        sc_paths = [s["path"] for s in state["shell"].get("shortcuts", [])]
        if sc_paths:
            removed["shortcuts"] = _delete_shortcuts(sc_paths, steps)

        # ---- Apps & Features ---------------------------------------------
        arp_key = state["shell"]["uninstall_key"]
        try:
            win_registry.delete_tree(arp_key["hive"], arp_key["key"])
        except AppPublishError as exc:
            raise AppPublishError(f"could not remove Apps & Features entry: {exc.message}", code="arp_remove_failed", exit_code=exc.exit_code, details=exc.details) from exc
        removed["arp"] = f"{arp_key['hive']}\\{arp_key['key']}"
        _step(steps, "arp.remove", "done", hive=arp_key["hive"], key=arp_key["key"])

        # ---- declared registry -------------------------------------------
        reg_entries = state.get("registry", [])
        if reg_entries:
            _remove_registry(reg_entries, steps)
            removed["registry_values"] = len(reg_entries)

        # ---- PATH ---------------------------------------------------------
        if state.get("path"):
            if _apply_path_remove(ctx, state.get("path"), steps):
                removed["path_entry"] = state["path"].get("entry")

        # ---- firewall -----------------------------------------------------
        fw_names = [r["name"] for r in state.get("firewall", {}).get("rules", [])]
        if fw_names:
            if skip_elevated or not elevated_allowed or env.sandbox is not None:
                pending.append({"id": "firewall", "title": "Remove firewall rules", "remove": fw_names})
                warnings.append("firewall rules are still present: re-run uninstall with --elevate" + (" (sandbox mode never touches the real firewall)" if env.sandbox is not None else ""))
                _step(steps, "firewall.remove", "skipped", reason="elevation required or sandbox", names=fw_names)
            else:
                removed_fw = win_shell.firewall_remove(fw_names)
                removed["firewall_rules"] = removed_fw
                _step(steps, "firewall.remove", "done", removed=removed_fw)

        # ---- post-uninstall hooks ----------------------------------------
        post_hooks = state.get("hooks", {}).get("post_uninstall", [])
        if post_hooks:
            _run_hooks(ctx, post_hooks, steps=steps, elevated_allowed=elevated_allowed and not skip_elevated, pending=pending, warnings=warnings)

        # ---- data dirs -----------------------------------------------------
        preserved: list[str] = []
        data_dirs = list(state.get("data_dirs", []))
        if purge:
            for d in data_dirs:
                if not _safe_data_dir(d, env):
                    warnings.append(f"refusing to purge data dir outside user profile/appdata roots: {d}")
                    continue
                p = Path(d)
                if p.exists():
                    try:
                        shutil.rmtree(p)
                        removed["data_dirs"].append(str(p))
                        _step(steps, "data.purge", "done", path=str(p))
                    except OSError as exc:
                        warnings.append(f"could not purge data dir {p}: {exc}")
        else:
            preserved = [d for d in data_dirs if Path(d).exists()]

        # ---- uninstaller + state -----------------------------------------
        uninst = Path(state["shell"]["uninstaller"])
        try:
            if uninst.exists():
                uninst.unlink()
                removed["uninstaller"] = str(uninst)
                _step(steps, "uninstaller.remove", "done", path=str(uninst))
        except OSError as exc:
            warnings.append(f"could not remove uninstaller {uninst}: {exc}")
        delete_state(env, ctx.manifest.id)
        removed["state"] = str(state_path(env, ctx.manifest.id))
        _step(steps, "state.remove", "done", path=removed["state"])

        # ---- leftover detection -------------------------------------------
        leftovers: list[str] = []
        if install_root.exists():
            leftovers.append(str(install_root))
        for sc in sc_paths:
            if Path(sc).exists():
                leftovers.append(sc)
        if win_registry.key_exists(arp_key["hive"], arp_key["key"]):
            leftovers.append(f"{arp_key['hive']}\\{arp_key['key']}")
        if uninst.exists():
            leftovers.append(str(uninst))
        if state_path(env, ctx.manifest.id).exists():
            leftovers.append(str(state_path(env, ctx.manifest.id)))

        complete = not leftovers and not pending
        result = _result("uninstall")
        result.update(
            {
                "app": {"id": ctx.manifest.id, "name": ctx.manifest.name, "publisher": ctx.manifest.publisher, "kind": ctx.manifest.kind, "version": state["app"]["version"]},
                "installed": False,
                "changed": True,
                "complete": complete,
                "dry_run": False,
                "environment": env.describe(),
                "removed": removed,
                "preserved": {"data_dirs": preserved},
                "pending_elevated": pending,
                "leftovers": leftovers,
                "steps": steps,
                "warnings": warnings,
            }
        )
        if leftovers:
            result["ok"] = False
            result["exit_code"] = EXIT_ERROR
            result["error"] = {
                "code": "leftovers",
                "message": f"uninstall left {len(leftovers)} item(s) behind",
                "details": {"leftovers": leftovers},
            }
        return result


# --------------------------------------------------------------------------
# status
# --------------------------------------------------------------------------

def status_report(ctx: Context, env: Env, state: dict | None) -> dict:
    result = _result("status")
    result["app"] = {
        "id": ctx.manifest.id,
        "name": ctx.manifest.name,
        "publisher": ctx.manifest.publisher,
        "kind": ctx.manifest.kind,
        "source_version": ctx.version,
        "manifest": str(ctx.manifest.path),
    }
    result["environment"] = env.describe()
    result["warnings"] = list(ctx.warnings)
    if state is None:
        result.update({"installed": False, "version": None, "install_dir": str(ctx.app_root), "previous_available": False})
        return result

    install_root = Path(state["install"]["dir"])
    app_dir = Path(state["install"]["app_dir"])
    intact, issues = installed_files_intact(app_dir, state)
    running = [p.to_dict() for p in processes.pids_under(install_root)] if install_root.exists() else []
    shortcuts_report: list[dict] = []
    for s in state["shell"].get("shortcuts", []):
        try:
            actual = win_shell.shortcut_read(Path(s["path"]))
            mism = compare_shortcut(actual, s)
        except AppPublishError as exc:
            actual = {"exists": False}
            mism = ["read_error: " + exc.message]
        shortcuts_report.append({"path": s["path"], "kind": s.get("kind"), "exists": bool(actual.get("exists")), "ok": not mism, "mismatches": mism})

    arp_key = state["shell"]["uninstall_key"]
    arp_mism: list[str] = []
    arp_exists = win_registry.key_exists(arp_key["hive"], arp_key["key"])
    if arp_exists:
        for val in arp_values_from_state(state):
            got = win_registry.read_value(arp_key["hive"], arp_key["key"], val["name"])
            if got is None or got[1] != val["type"] or not _data_equal(got[0], val["data"], val["type"]):
                arp_mism.append(val["name"])

    reg_mism: list[str] = []
    for entry in state.get("registry", []):
        got = win_registry.read_value(entry["hive"], entry["full_key"], entry["value"])
        if got is None or got[1] != entry["type"] or not _data_equal(got[0], entry["data"], entry["type"]):
            reg_mism.append(f"{entry['full_key']}\\{entry['value'] or '(Default)'}")

    fw: dict = {"rules": [r["name"] for r in state.get("firewall", {}).get("rules", [])]}
    if fw["rules"]:
        if env.sandbox is not None:
            fw["status"] = "not_checked_sandbox"
        else:
            try:
                actual_rules = win_shell.firewall_query(fw["rules"])
                by_name = {r.get("name"): r for r in actual_rules}
                exe = str(app_dir / state["payload"]["launch"][0])
                mism = []
                for rule in state["firewall"]["rules"]:
                    m = firewall_rule_mismatches(by_name.get(rule["name"], {}), rule, exe)
                    if m:
                        mism.append(f"{rule['name']}: {','.join(m)}")
                fw["ok"] = not mism
                fw["mismatches"] = mism
            except AppPublishError as exc:
                fw["ok"] = False
                fw["error"] = exc.message

    path_present: bool | None = None
    if state.get("path"):
        env_hive, env_key = env.environment_key()
        entries = win_registry.get_path_entries(env_hive, env_key)[0]
        entry = state["path"]["entry"].rstrip("\\/").lower()
        path_present = any(p.strip().rstrip("\\/").lower() == entry for p in entries)

    previous = state.get("previous")
    prev_available = bool(previous and ctx.prev_dir.exists())
    lock = lock_holder(env, ctx.manifest.id)
    prev = state.get("previous") or {}
    result.update(
        {
            "installed": True,
            "version": state["app"]["version"],
            "source_version": ctx.version,
            "update_available": state["app"]["version"] != ctx.version,
            "install_dir": str(install_root),
            "app_dir": str(app_dir),
            "installed_at": state["install"].get("installed_at"),
            "updated_at": state["install"].get("updated_at"),
            "files": {"ok": intact, "total": len(state["payload"]["files"]), "missing": issues["missing"], "size_mismatch": issues["size_mismatch"], "marker": issues["marker"]},
            "running_processes": running,
            "shortcuts": shortcuts_report,
            "arp": {"exists": arp_exists, "key": f"{arp_key['hive']}\\{arp_key['key']}", "ok": arp_exists and not arp_mism, "mismatches": arp_mism},
            "registry": {"ok": not reg_mism, "mismatches": reg_mism},
            "firewall": fw,
            "path": {"entry": state["path"]["entry"], "present": path_present} if state.get("path") else None,
            "previous_version": prev_available and prev.get("app", {}).get("version"),
            "previous_available": prev_available,
            "pending_elevated": state.get("pending_elevated", []),
            "lock": lock,
            "uninstaller": state["shell"].get("uninstaller"),
        }
    )
    return result


def launch_existing(ctx: Context, env: Env) -> dict:
    state = load_state(env, ctx.manifest.id)
    if state is None:
        raise AppPublishError("app is not installed", code="not_installed", exit_code=EXIT_ERROR)
    exe = Path(state["install"]["app_dir"]) / state["payload"]["launch"][0]
    if not exe.is_file():
        raise AppPublishError(f"installed executable is missing: {exe}", code="executable_missing", exit_code=EXIT_ERROR)
    return _launch_installed(ctx, state)


def run_build(manifest: Manifest) -> dict:
    if not manifest.build:
        raise AppPublishError("--build requested but [source] build is not defined in the manifest", code="build_not_defined", exit_code=2)
    started = time.monotonic()
    try:
        proc = subprocess.run(
            list(manifest.build),
            cwd=str(manifest.source_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=1800,
        )
    except FileNotFoundError as exc:
        raise AppPublishError(f"build command not found: {manifest.build[0]}", code="build_failed", exit_code=EXIT_ERROR, details={"command": manifest.build}) from exc
    except subprocess.TimeoutExpired as exc:
        raise AppPublishError("build command timed out after 1800s", code="build_failed", exit_code=EXIT_ERROR, details={"command": manifest.build}) from exc
    info = {
        "command": list(manifest.build),
        "cwd": str(manifest.source_root),
        "returncode": proc.returncode,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "stdout": tail(proc.stdout, 2000),
        "stderr": tail(proc.stderr, 2000),
    }
    if proc.returncode != 0:
        raise AppPublishError(
            f"build command failed with exit code {proc.returncode}",
            code="build_failed",
            exit_code=EXIT_ERROR,
            details=info,
        )
    return info
