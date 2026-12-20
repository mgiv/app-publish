"""Command-line interface for app-publish (stable JSON + concise human output)."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import __version__, icons
from .engine import (
    _result,
    elevation_needed_for,
    execute_install,
    execute_rollback,
    execute_uninstall,
    run_build,
    status_report,
)
from .environment import build_env
from .errors import AppPublishError, EXIT_ERROR, EXIT_OK, EXIT_USAGE, EXIT_VERIFY
from .manifest import find_manifest, load_manifest
from .planning import compute_install_plan, make_context, public_plan
from .state import load_state
from .util import format_bytes, which
from .verification import summarize, verify_installed, verify_source


class _ExitWithCode(Exception):
    def __init__(self, code: int) -> None:
        self.code = code


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--manifest", "-m", help="path to publish.toml (default: ./publish.toml)")
    parser.add_argument("--json", action="store_true", help="emit a single JSON object on stdout")
    parser.add_argument("--sandbox", metavar="DIR", help="isolate files and registry under DIR (no real install side effects)")


def _add_hidden_elevated(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--elevated", action="store_true", help=argparse.SUPPRESS)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="app-publish",
        description="Agent-oriented app publishing lifecycle for Windows: plan, install/update, verify, rollback, uninstall.",
    )
    p.add_argument("--version", action="version", version=f"app-publish {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")
    common = argparse.ArgumentParser(add_help=False)
    _add_common(common)

    sub.add_parser("plan", parents=[common], help="show desired-vs-current actions without changing anything")

    for name in ("install", "update"):
        sp = sub.add_parser(name, parents=[common], help="install or idempotently update the app (staged atomic swap, keeps previous version)")
        sp.add_argument("--dry-run", action="store_true", help="show the plan instead of applying")
        sp.add_argument("--build", action="store_true", help="run [source] build first")
        sp.add_argument("--force", action="store_true", help="allow terminating the running app (processes matched by install path)")
        sp.add_argument("--force-reinstall", action="store_true", help="stage and swap even when payload/version are unchanged")
        sp.add_argument("--quit-timeout", type=float, default=None, metavar="SECS", help="override graceful quit wait")
        sp.add_argument("--elevate", action="store_true", help="re-run elevated via gsudo/UAC when elevated steps are required")
        sp.add_argument("--skip-elevated", action="store_true", help="apply user-level steps and leave elevated steps pending")
        sp.add_argument("--no-verify", action="store_true", help="skip post-install verification")
        sp.add_argument("--launch", action="store_true", help="launch the installed app after a successful install")
        _add_hidden_elevated(sp)

    sub.add_parser("status", parents=[common], help="installed state, running processes, shortcuts, ARP, firewall, lock")

    sp = sub.add_parser("verify", parents=[common], help="verify installed app (or source payload with --source)")
    sp.add_argument("--source", action="store_true", help="verify the source payload without touching the installed app")
    sp.add_argument("--smoke", action="store_true", help="run a bounded launch/smoke test and clean up only the process it started")

    sp = sub.add_parser("rollback", parents=[common], help="swap the previous version back into place")
    sp.add_argument("--dry-run", action="store_true", help="show the rollback plan instead of applying")
    sp.add_argument("--force", action="store_true", help="allow terminating the running app")
    sp.add_argument("--quit-timeout", type=float, default=None, metavar="SECS", help="override graceful quit wait")
    sp.add_argument("--elevate", action="store_true", help="re-run elevated via gsudo/UAC when elevated steps are required")
    sp.add_argument("--skip-elevated", action="store_true", help="apply user steps and leave elevated steps pending")
    sp.add_argument("--no-verify", action="store_true", help="skip verification after rollback")
    _add_hidden_elevated(sp)

    sp = sub.add_parser("uninstall", parents=[common], help="remove the installed app, keeping declared user data unless --purge")
    sp.add_argument("--dry-run", action="store_true", help="show what would be removed")
    sp.add_argument("--force", action="store_true", help="allow terminating the running app")
    sp.add_argument("--quit-timeout", type=float, default=None, metavar="SECS", help="override graceful quit wait")
    sp.add_argument("--purge", action="store_true", help="also delete declared [app] data_dirs (inside user profile/appdata)")
    sp.add_argument("--repair", action="store_true", help="remove an unmarked directory at the recorded install path (leftover from a failed uninstall)")
    sp.add_argument("--keep-config", action="store_true", help="keep declared data dirs (the default; accepted for clarity)")
    sp.add_argument("--elevate", action="store_true", help="re-run elevated via gsudo/UAC when elevated steps are required")
    sp.add_argument("--skip-elevated", action="store_true", help="remove user-level pieces and leave elevated steps pending")
    _add_hidden_elevated(sp)

    icon = sub.add_parser("icon", help="icon helpers: build a multi-size .ico or inspect one")
    icon_sub = icon.add_subparsers(dest="icon_command", required=True, metavar="ACTION")
    ib = icon_sub.add_parser("build", help="build a multi-size .ico (small sizes as 32-bit DIB, 256 as PNG)")
    ib.add_argument("--from", dest="source", required=True, help="source image (PNG recommended)")
    ib.add_argument("--out", required=True, help="output .ico path")
    ib.add_argument("--sizes", default=None, help="comma-separated sizes (default 16,20,24,32,40,48,64,128,256)")
    ib.add_argument("--json", action="store_true", help="emit JSON")
    ii = icon_sub.add_parser("inspect", help="inspect an .ico's entries and size health")
    ii.add_argument("path", help="path to .ico")
    ii.add_argument("--json", action="store_true", help="emit JSON")
    return p


def _reexec_elevated(argv: list[str]) -> None:
    gsudo = which("gsudo") or which("gsudo.exe")
    if not gsudo:
        raise AppPublishError(
            "elevation requested but gsudo was not found on PATH",
            code="gsudo_missing",
            exit_code=4,
            hints=["Install gsudo (scoop install gsudo) or run the command from an elevated shell."],
        )
    src_dir = str(Path(__file__).resolve().parent.parent)
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = src_dir + (os.pathsep + existing if existing else "")
    child = [gsudo, sys.executable, "-m", "app_publish", *argv, "--elevated"]
    try:
        proc = subprocess.run(child, env=env)
    except OSError as exc:
        raise AppPublishError(f"could not start gsudo: {exc}", code="elevation_failed", exit_code=4) from exc
    raise _ExitWithCode(proc.returncode)


def _plan_envelope(ctx, env, plan: dict, command: str) -> dict:
    result = _result(command)
    result.update(public_plan(plan))
    result["dry_run"] = True
    result["app"] = {
        "id": ctx.manifest.id,
        "name": ctx.manifest.name,
        "publisher": ctx.manifest.publisher,
        "kind": ctx.manifest.kind,
        "target_version": ctx.version,
        "installed_version": plan["installed_version"],
    }
    result["environment"] = env.describe()
    return result


def _verify_envelope(ctx, env, cmd: str, res: dict, *, source: bool, state: dict | None) -> dict:
    result = _result("verify")
    result.pop("ok", None)
    result.pop("exit_code", None)
    result["subcommand"] = cmd
    result["scope"] = "source" if source else "installed"
    result["ok"] = bool(res["ok"])
    result["exit_code"] = EXIT_OK if res["ok"] else EXIT_VERIFY
    version = ctx.version if source else (state["app"]["version"] if state else None)
    result["app"] = {
        "id": ctx.manifest.id,
        "name": ctx.manifest.name,
        "publisher": ctx.manifest.publisher,
        "kind": ctx.manifest.kind,
        "version": version,
        "target_version": ctx.version,
    }
    result["environment"] = env.describe()
    result["checks"] = res["checks"]
    result["summary"] = res["summary"]
    result["smoke"] = res.get("smoke")
    result["warnings"] = list(ctx.warnings)
    if not res["ok"]:
        failed = [c["id"] for c in res["checks"] if c["status"] == "fail"]
        result["error"] = {
            "code": "verification_failed",
            "message": f"{len(failed)} verification check(s) failed",
            "details": {"failed": failed},
        }
    return result


def _run_manifest_command(args: argparse.Namespace, argv: list[str]) -> dict:
    cmd = args.command
    manifest_path = find_manifest(args.manifest)
    manifest = load_manifest(manifest_path)

    build_info: dict | None = None
    if getattr(args, "build", False):
        if cmd not in ("install", "update"):
            raise AppPublishError("--build is only valid for install/update", code="usage", exit_code=EXIT_USAGE)
        build_info = run_build(manifest)

    if args.sandbox and manifest.windows.scope == "machine":
        raise AppPublishError("--sandbox cannot be combined with windows.scope = \"machine\"", code="usage", exit_code=EXIT_USAGE)

    env = build_env(scope=manifest.windows.scope, sandbox=args.sandbox)
    state = load_state(env, manifest.id)

    if cmd in ("install", "update", "rollback", "uninstall") and not getattr(args, "dry_run", False):
        reasons = elevation_needed_for(manifest, env, state, cmd)
        if getattr(args, "elevate", False) and reasons and not env.is_admin and not getattr(args, "elevated", False):
            _reexec_elevated(argv)

    require_source = cmd in ("plan", "install", "update") or (cmd == "verify" and bool(getattr(args, "source", False)))
    ctx = make_context(manifest, env, require_source=require_source, state=state)

    if cmd == "plan":
        state = load_state(env, manifest.id)
        plan = compute_install_plan(ctx, state, command="plan", force=False, force_reinstall=False)
        return _plan_envelope(ctx, env, plan, "plan")

    if cmd in ("install", "update"):
        result = execute_install(ctx, env, command=cmd, args=args)
        if build_info is not None:
            result["build"] = build_info
        return result

    if cmd == "status":
        return status_report(ctx, env, state)

    if cmd == "verify":
        if args.source:
            res = verify_source(ctx, smoke=bool(args.smoke))
            return _verify_envelope(ctx, env, "verify --source", res, source=True, state=state)
        res = verify_installed(ctx, state, smoke=bool(args.smoke))
        return _verify_envelope(ctx, env, "verify", res, source=False, state=state)

    if cmd == "rollback":
        return execute_rollback(ctx, env, args=args)

    if cmd == "uninstall":
        return execute_uninstall(ctx, env, args=args)

    raise AppPublishError(f"unknown command: {cmd}", code="usage", exit_code=EXIT_USAGE)


# --------------------------------------------------------------------------
# icon commands
# --------------------------------------------------------------------------

def _run_icon(args: argparse.Namespace) -> int:
    if args.icon_command == "build":
        try:
            info = icons.build_ico(args.source, args.out, args.sizes)
        except AppPublishError as exc:
            payload = {"schema": 1, "tool": "app-publish", "tool_version": __version__, "command": "icon build", "ok": False, "exit_code": exc.exit_code, "error": exc.to_dict()}
            if args.json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print(f"error [{exc.code}]: {exc.message}", file=sys.stderr)
            return exc.exit_code
        payload = {"schema": 1, "tool": "app-publish", "tool_version": __version__, "command": "icon build", "ok": True, "exit_code": 0, **info}
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"wrote {info['out']} ({info['bytes']} bytes, sizes {info['sizes']})")
        return 0
    health = icons.ico_health(args.path)
    valid = bool(health.get("exists") and health.get("valid"))
    payload = {"schema": 1, "tool": "app-publish", "tool_version": __version__, "command": "icon inspect", "ok": valid, "exit_code": 0 if valid else EXIT_VERIFY, "path": str(args.path), "health": health}
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        if not health.get("exists"):
            print(f"missing: {args.path}")
        elif not health.get("valid"):
            print(f"invalid or incomplete icon: {args.path} (sizes={health.get('sizes')}, missing_small={health.get('missing_small')})")
        else:
            print(f"{args.path}: sizes {health['sizes']}" + (" (256 px missing)" if health.get("missing_256") else ""))
            for e in health.get("entries", []):
                print(f"  {e['width']}x{e['height']} {e['bit_count']}-bit {'PNG' if e['is_png'] else 'DIB'} {e['bytes']} bytes")
    return 0 if valid else EXIT_VERIFY


# --------------------------------------------------------------------------
# human output
# --------------------------------------------------------------------------

def _fmt_checks(checks: list[dict], all_checks: bool = False) -> list[str]:
    lines: list[str] = []
    for c in checks:
        if not all_checks and c["status"] == "pass":
            continue
        tag = {"pass": "ok", "warn": "warn", "fail": "FAIL", "skip": "skip"}.get(c["status"], c["status"])
        lines.append(f"  [{tag}] {c['id']}: {c['message']}")
    return lines


def _fmt_plan(result: dict) -> str:
    app = result.get("app", {})
    lines = [f"{app.get('name', '?')} {app.get('target_version', '?')} ({app.get('id', '?')}) - {app.get('kind', '?')}"]
    if "installed" in result:
        inst = result.get("installed_version")
        lines.append(f"installed: {'yes, ' + str(inst) if result.get('installed') else 'no'}   target: {result.get('target_version')}   changed: {result.get('changed')}")
    actions = result.get("actions") or []
    if actions:
        lines.append("actions:")
        for a in actions:
            lines.append(f"  [{a.get('elevation', 'user')}] {a.get('title', a.get('id'))}")
    for b in result.get("blockers") or []:
        lines.append(f"BLOCKER [{b.get('code')}]: {b.get('message')}")
    if result.get("needs_elevation") or result.get("needs_elevation") is False:
        pass
    if result.get("needs_elevation"):
        lines.append("elevation needed: " + ", ".join(result.get("elevation_reasons") or []))
    elif "needs_elevation" in result:
        lines.append("elevation: not required")
    for w in result.get("warnings") or []:
        lines.append(f"warning: {w}")
    return "\n".join(lines)


def _fmt_install(result: dict) -> str:
    app = result.get("app", {})
    lines: list[str] = []
    if not result.get("ok"):
        err = result.get("error") or {}
        lines.append(f"FAILED: {app.get('name')} {result.get('version')} - {err.get('message', 'unknown error')}")
    elif result.get("changed") is False:
        lines.append(f"{app.get('name')} {result.get('version')}: already installed and current")
    else:
        lines.append(f"{app.get('name')} {result.get('version')}: {'installed' if not result.get('previous_version') else 'updated'} ({app.get('id')})")
    for key in ("install_dir", "app_dir", "uninstaller"):
        if result.get(key):
            lines.append(f"  {key}: {result[key]}")
    for sc in result.get("shortcuts") or []:
        lines.append(f"  shortcut: {sc}")
    if result.get("previous_version"):
        lines.append(f"  previous version kept: {result['previous_version']} (rollback available)")
    if result.get("launched"):
        lines.append(f"  launched: PID {result['launched']['pid']}")
    ver = result.get("verification")
    if ver:
        counts = ver["summary"]["counts"]
        lines.append(f"verification: {'ok' if ver['ok'] else 'FAILED'} (pass {counts.get('pass', 0)}, warn {counts.get('warn', 0)}, fail {counts.get('fail', 0)}, skip {counts.get('skip', 0)})")
        lines.extend(_fmt_checks(ver["checks"], all_checks=False))
    if result.get("pending_elevated"):
        lines.append("pending elevated steps (re-run with --elevate):")
        for p in result["pending_elevated"]:
            lines.append(f"  - {p.get('title', p.get('id'))}")
    for w in result.get("warnings") or []:
        lines.append(f"warning: {w}")
    return "\n".join(lines)


def _fmt_verify(result: dict) -> str:
    counts = result["summary"]["counts"]
    lines = [f"verify ({result.get('scope', 'installed')}): {'OK' if result.get('ok') else 'FAILED'} (pass {counts.get('pass', 0)}, warn {counts.get('warn', 0)}, fail {counts.get('fail', 0)}, skip {counts.get('skip', 0)})"]
    lines.extend(_fmt_checks(result.get("checks", []), all_checks=True))
    for w in result.get("warnings") or []:
        lines.append(f"warning: {w}")
    return "\n".join(lines)


def _fmt_status(result: dict) -> str:
    app = result.get("app", {})
    if not result.get("installed"):
        return f"{app.get('name')}: not installed (target {app.get('source_version')})"
    lines = [f"{app.get('name')} {result.get('version')} installed at {result.get('install_dir')}"]
    files = result.get("files", {})
    lines.append(f"  files: {'intact' if files.get('ok') else 'DRIFTED'} ({files.get('total', 0)} files, marker={files.get('marker')})")
    running = result.get("running_processes") or []
    lines.append("  running: " + (", ".join(f"{p['name']} PID {p['pid']}" for p in running) if running else "no"))
    for sc in result.get("shortcuts", []):
        lines.append(f"  shortcut {sc['kind']}: {sc['path']} " + ("ok" if sc.get("ok") else f"MISMATCH {sc.get('mismatches')}"))
    arp = result.get("arp", {})
    lines.append(f"  Apps & Features: {arp.get('key')} " + ("ok" if arp.get("ok") else f"PROBLEM {arp.get('mismatches')}"))
    if result.get("registry") and not result["registry"].get("ok"):
        lines.append(f"  declared registry mismatches: {result['registry'].get('mismatches')}")
    fw = result.get("firewall") or {}
    if fw.get("rules"):
        lines.append(f"  firewall: {fw.get('rules')} " + ("not checked (sandbox)" if fw.get("status") == "not_checked_sandbox" else ("ok" if fw.get("ok") else f"PROBLEM {fw.get('mismatches') or fw.get('error')}")))
    if result.get("path"):
        lines.append(f"  PATH entry: {result['path']['entry']} " + ("present" if result["path"]["present"] else "MISSING"))
    if result.get("previous_available"):
        lines.append(f"  rollback: previous version {result.get('previous_version')} available")
    if result.get("pending_elevated"):
        lines.append(f"  pending elevated steps: {len(result['pending_elevated'])} (re-run with --elevate)")
    if result.get("lock"):
        lines.append(f"  lock held: {result['lock']}")
    if result.get("update_available") and result.get("source_version"):
        lines.append(f"  source manifest version: {result['source_version']} (update available)")
    for w in result.get("warnings") or []:
        lines.append(f"warning: {w}")
    return "\n".join(lines)


def _fmt_uninstall(result: dict) -> str:
    app = result.get("app", {})
    if result.get("dry_run"):
        lines = [f"uninstall {app.get('name')} {result.get('installed_version') or app.get('version')} (dry run)"]
        for a in result.get("actions") or []:
            lines.append(f"  [{a.get('elevation', 'user')}] {a.get('title', a.get('id'))}")
        if result.get("preserved_data_dirs"):
            lines.append("  preserved data dirs: " + ", ".join(result["preserved_data_dirs"]))
        return "\n".join(lines)
    if not result.get("changed"):
        return "; ".join(result.get("warnings") or ["not installed"])
    lines = [f"uninstalled {app.get('name')} {app.get('version')}" + ("" if result.get("ok") else " (with leftovers)")]
    rem = result.get("removed", {})
    if rem.get("files"):
        lines.append(f"  removed files: {rem['files']}")
    lines.append(f"  removed shortcuts: {len(rem.get('shortcuts') or [])}, ARP: {rem.get('arp')}, registry values: {rem.get('registry_values', 0)}")
    if rem.get("firewall_rules"):
        lines.append(f"  removed firewall rules: {', '.join(rem['firewall_rules'])}")
    if rem.get("data_dirs"):
        lines.append(f"  purged data dirs: {', '.join(rem['data_dirs'])}")
    pres = (result.get("preserved") or {}).get("data_dirs") or []
    if pres:
        lines.append("  preserved data dirs (use --purge to remove): " + ", ".join(pres))
    for p in result.get("pending_elevated") or []:
        lines.append(f"  pending elevated: {p.get('title', p.get('id'))} (re-run with --elevate)")
    for left in result.get("leftovers") or []:
        lines.append(f"  leftover: {left}")
    for w in result.get("warnings") or []:
        lines.append(f"warning: {w}")
    return "\n".join(lines)


def _fmt_rollback(result: dict) -> str:
    app = result.get("app", {})
    if result.get("dry_run"):
        lines = [f"rollback {app.get('name')} {result.get('from_version')} -> {result.get('to_version')} (dry run)"]
        for a in result.get("actions") or []:
            lines.append(f"  [{a.get('elevation', 'user')}] {a.get('title', a.get('id'))}")
        return "\n".join(lines)
    lines = []
    if result.get("ok"):
        lines.append(f"rolled back {app.get('name')} {result.get('from_version')} -> {result.get('to_version')}")
    else:
        lines.append(f"rollback {app.get('name')} -> {result.get('to_version')} FAILED verification: {(result.get('error') or {}).get('message')}")
    ver = result.get("verification")
    if ver:
        counts = ver["summary"]["counts"]
        lines.append(f"verification: {'ok' if ver['ok'] else 'FAILED'} (pass {counts.get('pass', 0)}, warn {counts.get('warn', 0)}, fail {counts.get('fail', 0)})")
        lines.extend(_fmt_checks(ver["checks"], all_checks=False))
    for p in result.get("pending_elevated") or []:
        lines.append(f"pending elevated: {p.get('title', p.get('id'))} (re-run with --elevate)")
    for w in result.get("warnings") or []:
        lines.append(f"warning: {w}")
    return "\n".join(lines)


def human_render(cmd: str, result: dict) -> str:
    if cmd in ("plan",) or (cmd in ("install", "update", "uninstall", "rollback") and result.get("dry_run")):
        return _fmt_plan(result)
    if cmd in ("install", "update"):
        return _fmt_install(result)
    if cmd == "verify":
        return _fmt_verify(result)
    if cmd == "status":
        return _fmt_status(result)
    if cmd == "uninstall":
        return _fmt_uninstall(result)
    if cmd == "rollback":
        return _fmt_rollback(result)
    return json.dumps(result, ensure_ascii=False, indent=2)


def main(argv: list[str] | None = None) -> int:
    argv_list = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(argv_list)
    cmd = args.command
    if cmd == "icon":
        return _run_icon(args)
    try:
        result = _run_manifest_command(args, argv_list)
    except _ExitWithCode as exc:
        return exc.code
    except AppPublishError as exc:
        payload = {
            "schema": 1,
            "tool": "app-publish",
            "tool_version": __version__,
            "command": cmd,
            "ok": False,
            "exit_code": exc.exit_code,
            "error": exc.to_dict(),
        }
        if getattr(args, "json", False):
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"error [{exc.code}]: {exc.message}", file=sys.stderr)
            for h in exc.hints:
                print(f"  hint: {h}", file=sys.stderr)
            if exc.details and os.environ.get("APP_PUBLISH_DEBUG"):
                print(json.dumps(exc.details, ensure_ascii=False, indent=2), file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # last-resort structured error
        payload = {
            "schema": 1,
            "tool": "app-publish",
            "tool_version": __version__,
            "command": cmd,
            "ok": False,
            "exit_code": EXIT_ERROR,
            "error": {"code": "internal_error", "message": f"{type(exc).__name__}: {exc}"},
        }
        if getattr(args, "json", False):
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(human_render(cmd, result))
    code = int(result.get("exit_code", 0 if result.get("ok") else EXIT_ERROR))
    return code
