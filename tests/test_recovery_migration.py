"""Recovery, migration-conflict and partial-install regression tests."""

from __future__ import annotations

import contextlib
import ctypes
import os
import socket
import subprocess
import time
from ctypes import wintypes
from pathlib import Path

from app_publish import engine, planning, win_registry, win_shell
from app_publish.environment import build_env
from app_publish.errors import AppPublishError
from app_publish.manifest import load_manifest
from app_publish.planning import make_context
from app_publish.state import load_state

CREATE_NO_WINDOW = 0x08000000
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x80
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


@contextlib.contextmanager
def lock_file_no_delete(path: Path):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    handle = k32.CreateFileW(str(path), GENERIC_READ, FILE_SHARE_READ, None, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None)
    if not handle or handle == INVALID_HANDLE_VALUE:
        raise OSError(ctypes.get_last_error(), "CreateFileW failed")
    try:
        yield handle
    finally:
        k32.CloseHandle(handle)


def _args(app: dict, cmd: str, *extra: str) -> list[str]:
    return [cmd, "--manifest", str(app["manifest"]), "--sandbox", str(app["sandbox"]), *extra]


def _run_uninstaller(script: Path, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), *extra],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=150,
        creationflags=CREATE_NO_WINDOW,
    )


def _wait_gone(path: Path, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while path.exists() and time.monotonic() < deadline:
        time.sleep(0.25)
    return not path.exists()


def test_standalone_uninstaller_keeps_marker_when_file_locked_and_retries(make_app, run_json_cli):
    app = make_app(start_menu=True)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True, r
    env = build_env(sandbox=str(app["sandbox"]))
    install_dir = Path(r["install_dir"])
    app_dir = Path(r["app_dir"])
    uninstaller = Path(r["uninstaller"])
    shortcut = Path(r["shortcuts"][0])
    marker = app_dir / ".app-publish.json"
    assert marker.is_file()

    with lock_file_no_delete(app_dir / "DemoGui.exe"):
        proc = _run_uninstaller(uninstaller)
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert install_dir.is_dir()
        assert marker.is_file(), "failed file removal must leave the ownership marker in place"
        assert shortcut.exists()
        assert uninstaller.exists()
        assert load_state(env, app["id"]) is not None
        hive, key = env.uninstall_key(app["id"])
        assert win_registry.key_exists(hive, key)
        log = env.logs_dir / f"uninstall-{app['id']}.log"
        assert log.is_file()
        text = log.read_text(encoding="utf-8", errors="replace")
        assert "file removal failed" in text
        assert "retry" in text.lower()

    proc2 = _run_uninstaller(uninstaller)
    assert proc2.returncode == 0, proc2.stdout + proc2.stderr
    assert not install_dir.exists()
    assert not shortcut.exists()
    assert load_state(env, app["id"]) is None
    assert _wait_gone(uninstaller)


def test_standalone_uninstaller_repairs_unmarked_leftover(make_app, run_json_cli):
    app = make_app(start_menu=True)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True, r
    install_dir = Path(r["install_dir"])
    for sub in ("app", "previous"):
        marker = install_dir / sub / ".app-publish.json"
        if marker.exists():
            marker.unlink()
    proc = _run_uninstaller(Path(r["uninstaller"]))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not install_dir.exists()


def test_standalone_uninstaller_refuses_unmarked_with_extra_file_unless_repair(make_app, run_json_cli):
    app = make_app(start_menu=True)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True, r
    env = build_env(sandbox=str(app["sandbox"]))
    install_dir = Path(r["install_dir"])
    app_dir = Path(r["app_dir"])
    uninstaller = Path(r["uninstaller"])
    marker = app_dir / ".app-publish.json"
    if marker.exists():
        marker.unlink()
    (app_dir / "extra-user-file.txt").write_text("keep me", encoding="utf-8")

    proc = _run_uninstaller(uninstaller)
    assert proc.returncode == 1
    assert install_dir.is_dir() and (app_dir / "extra-user-file.txt").is_file()
    log = env.logs_dir / f"uninstall-{app['id']}.log"
    assert "refusing to delete unmarked directory" in log.read_text(encoding="utf-8", errors="replace")

    proc2 = _run_uninstaller(uninstaller, "-Repair")
    assert proc2.returncode == 0, proc2.stdout + proc2.stderr
    assert not install_dir.exists()


def test_cli_uninstall_keeps_marker_when_file_locked_and_retry_succeeds(make_app, run_json_cli):
    app = make_app(start_menu=True)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True, r
    env = build_env(sandbox=str(app["sandbox"]))
    install_dir = Path(r["install_dir"])
    app_dir = Path(r["app_dir"])
    shortcut = Path(r["shortcuts"][0])

    with lock_file_no_delete(app_dir / "DemoGui.exe"):
        code, u = run_json_cli(_args(app, "uninstall"))
        assert code == 6 and u["ok"] is False
        err = u["error"]
        assert err["code"] == "files_locked"
        assert err["details"]["marker_preserved"] is True
        assert (app_dir / ".app-publish.json").is_file()
        assert (app_dir / "DemoGui.exe").is_file()
        assert shortcut.exists()
        assert load_state(env, app["id"]) is not None
        hive, key = env.uninstall_key(app["id"])
        assert win_registry.key_exists(hive, key)
        assert any("marker was kept" in h or "retried" in h for h in err.get("hints", []))

    code, u2 = run_json_cli(_args(app, "uninstall"))
    assert code == 0 and u2["ok"] is True and u2["complete"] is True, u2
    assert not install_dir.exists()
    assert load_state(env, app["id"]) is None


def test_cli_uninstall_repairs_unmarked_leftover_and_repair_flag(make_app, run_json_cli):
    app = make_app(start_menu=True)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0
    install_dir = Path(r["install_dir"])
    app_dir = Path(r["app_dir"])
    marker = app_dir / ".app-publish.json"
    marker.unlink()

    # exact recorded file set: auto-repair without --repair
    code, u = run_json_cli(_args(app, "uninstall"))
    assert code == 0 and u["ok"] is True and u["complete"] is True, u
    assert not install_dir.exists()
    assert any(s["id"] == "ownership.repair" and s["detail"]["reason"] == "matched recorded state" for s in u["steps"])
    assert any("matches recorded state" in w or "no ownership marker" in w for w in u["warnings"])

    # extra file present: refuse without --repair, then allow explicitly
    code, r2 = run_json_cli(_args(app, "install"))
    assert code == 0
    marker.unlink()
    (app_dir / "extra-user-file.txt").write_text("keep me", encoding="utf-8")
    code, u2 = run_json_cli(_args(app, "uninstall"))
    assert code == 1 and u2["error"]["code"] == "ownership_violation"
    assert u2["error"]["details"]["repairable"] is False
    assert any("--repair" in h for h in u2["error"].get("hints", []))
    assert install_dir.is_dir()

    code, u3 = run_json_cli(_args(app, "uninstall", "--repair"))
    assert code == 0 and u3["ok"] is True and u3["complete"] is True, u3
    assert not install_dir.exists()
    assert any("--repair" in w for w in u3["warnings"])


def test_plan_flags_shortcut_arp_and_directory_conflicts(make_app, run_json_cli, tmp_path):
    app = make_app(start_menu=True)
    env = build_env(sandbox=str(app["sandbox"]))
    old_target = tmp_path / "old_install" / "DemoGui.exe"
    old_target.parent.mkdir(parents=True)
    old_target.write_text("old", encoding="utf-8")
    shortcut_path = env.start_menu / f"{app['name']}.lnk"
    win_shell.shortcut_write(shortcut_path, target=str(old_target), arguments="--old", aumid="old.aumid")

    parent = env.uninstall_key(app["id"])[1].rsplit("\\", 1)[0]
    old_key = parent + "\\OldDemo"
    win_registry.write_value("HKCU", old_key, "DisplayName", app["name"], "string")
    win_registry.write_value("HKCU", old_key, "UninstallString", f'"{old_target}" /uninstall', "string")
    win_registry.write_value("HKCU", old_key, "InstallLocation", str(old_target.parent), "string")

    sibling = env.programs_root / app["name"]
    sibling.mkdir(parents=True)

    code, p = run_json_cli(_args(app, "plan"))
    assert code == 0 and p["ok"] is True
    kinds = {c["kind"] for c in p["conflicts"]}
    assert {"shortcut", "arp", "directory"} <= kinds
    sc = next(c for c in p["conflicts"] if c["kind"] == "shortcut")
    assert sc["existing_target"] == str(old_target)
    assert sc["expected_target"].endswith("DemoGui.exe")
    assert str(old_target) in sc["message"]
    arp = next(c for c in p["conflicts"] if c["kind"] == "arp")
    assert arp["display_name"] == app["name"] and "OldDemo" in arp["key"]
    assert p["applicable"] is True
    assert p["blockers"] == []


def test_plan_flags_port_owner_outside_install_dir(make_app, run_json_cli):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        extra = f'[[windows.firewall]]\nname = "Demo-Port-{port}"\nprotocol = "tcp"\nports = [{port}]\nprofile = "private"\n'
        app = make_app(start_menu=False, extra_windows=extra)
        code, p = run_json_cli(_args(app, "plan"))
        assert code == 0 and p["ok"] is True
        hits = [c for c in p["conflicts"] if c["kind"] == "port" and c["port"] == port]
        assert hits and hits[0]["pid"] == os.getpid()
        assert str(port) in hits[0]["message"] and "outside" in hits[0]["message"]
        assert any(a["id"] == "firewall.ensure" for a in p["actions"])
    finally:
        listener.close()


def test_firewall_conflict_scan_reports_foreign_rules_only(make_app, monkeypatch):
    extra = '[[windows.firewall]]\nname = "Demo-LAN-8770"\nprotocol = "tcp"\nports = [8770]\nprofile = "private"\n'
    app = make_app(start_menu=False, extra_windows=extra)
    env = build_env(sandbox=str(app["sandbox"]))
    manifest = load_manifest(app["manifest"])
    ctx = make_context(manifest, env, require_source=True)
    fake = [
        {"name": "Demo-LAN-8770", "display_name": "ours", "program": r"C:\old\x.exe", "protocol": "tcp", "ports": "8770", "enabled": "True"},
        {"name": "OldDebugRule", "display_name": "PencilBridge debug", "program": r"C:\old\target\debug\x.exe", "protocol": "tcp", "ports": "8770", "enabled": "True"},
        {"name": "DisabledRule", "display_name": "off", "program": r"C:\old\y.exe", "protocol": "tcp", "ports": "8770", "enabled": "False"},
    ]
    monkeypatch.setattr(planning.win_shell, "firewall_scan", lambda queries: fake)
    conflicts = planning.detect_conflicts(ctx, None, scan_firewall=True)
    fw = [c for c in conflicts if c["kind"] == "firewall"]
    assert [c["name"] for c in fw] == ["OldDebugRule"]
    assert "not managed by app-publish" in fw[0]["message"]


def test_partial_install_error_shape_and_reconcile(make_app, run_json_cli, monkeypatch):
    app = make_app(start_menu=True)

    def boom(state, steps):
        raise AppPublishError("simulated ARP failure", code="shell_op_failed", exit_code=1, details={"op": "arp-write"})

    monkeypatch.setattr(engine, "_write_arp", boom)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 1 and r["ok"] is False
    err = r["error"]
    assert err["code"] == "shell_op_failed"
    d = err["details"]
    assert d["partial"] is True and d["state_saved"] is True
    assert "swap" in d["applied"] and "shortcut.write:start_menu" in d["applied"]
    assert any(s["id"] == "swap" for s in d["steps"])
    assert any("re-run" in h.lower() for h in err.get("hints", []))
    env = build_env(sandbox=str(app["sandbox"]))
    assert load_state(env, app["id"]) is not None

    monkeypatch.undo()
    code, r2 = run_json_cli(_args(app, "install"))
    assert code == 0 and r2["ok"] is True and r2["changed"] is True, r2
    assert any(s["id"] == "arp.write" and s["status"] == "done" for s in r2["steps"])
    assert not any(s["id"] == "swap" for s in r2["steps"])
    assert r2["verification"]["ok"] is True
