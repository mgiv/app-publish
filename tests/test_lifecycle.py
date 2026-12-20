"""Install, update, rollback, uninstall and generated-uninstaller lifecycle tests."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from app_publish import icons, processes, win_registry, win_shell
from app_publish.environment import build_env
from app_publish.state import load_state, state_path


def _args(app: dict, cmd: str, *extra: str) -> list[str]:
    return [cmd, "--manifest", str(app["manifest"]), "--sandbox", str(app["sandbox"]), *extra]


def test_install_is_idempotent_and_verifies(make_app, run_json_cli, run):
    app = make_app(start_menu=True)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0, r
    assert r["ok"] is True and r["changed"] is True
    assert r["app"]["version"] == "1.2.3.4"
    install_dir = Path(r["install_dir"])
    app_dir = Path(r["app_dir"])
    assert (app_dir / "DemoGui.exe").is_file()
    assert (app_dir / "version.txt").read_text(encoding="utf-8") == "one"
    assert (app_dir / ".app-publish.json").is_file()
    shortcut = Path(r["shortcuts"][0])
    assert shortcut.is_file()
    assert r["verification"]["ok"] is True
    assert r["verification"]["summary"]["counts"]["fail"] == 0
    assert "preflight" not in json.dumps(r)

    # second install is a no-op
    code, r2 = run_json_cli(_args(app, "install"))
    assert code == 0 and r2["ok"] is True
    assert r2["changed"] is False
    assert r2["noop"] is True
    assert "already installed" in r2["message"]
    assert r2["steps"] == []
    assert r2["warnings"] == []

    # status agrees
    code, s = run_json_cli(_args(app, "status"))
    assert code == 0 and s["ok"] is True
    assert s["installed"] is True and s["version"] == "1.2.3.4"
    assert s["files"]["ok"] is True and s["files"]["marker"] is True
    assert s["arp"]["ok"] is True
    assert s["shortcuts"][0]["ok"] is True and s["shortcuts"][0]["exists"] is True
    assert s["running_processes"] == []

    # standalone verify
    code, v = run_json_cli(_args(app, "verify"))
    assert code == 0 and v["ok"] is True
    assert v["scope"] == "installed"
    assert v["summary"]["counts"]["fail"] == 0
    ids = {c["id"] for c in v["checks"]}
    assert {"files.present", "files.hashes", "pe.version_matches", "shortcut.start_menu.target",
            "shortcut.start_menu.aumid", "arp.values", "uninstaller.file"} <= ids

    # human output is readable
    code, out, err = run(_args(app, "status", "--json", "--dry-run") if False else ["status", "--manifest", str(app["manifest"]), "--sandbox", str(app["sandbox"])])
    assert code == 0 and app["name"] in out


def test_dry_run_writes_nothing(make_app, run_json_cli):
    app = make_app(start_menu=True)
    code, d = run_json_cli(_args(app, "install", "--dry-run"))
    assert code == 0 and d["ok"] is True and d["dry_run"] is True and d["changed"] is True
    assert not (app["sandbox"] / "LocalAppData" / "Programs" / app["id"]).exists()
    assert not list(app["sandbox"].glob("**/*.lnk")) if app["sandbox"].exists() else True
    env = build_env(sandbox=str(app["sandbox"]))
    hive, key = env.uninstall_key(app["id"])
    assert not win_registry.key_exists(hive, key)

    code, p = run_json_cli(_args(app, "plan"))
    assert code == 0 and p["ok"] is True and p["dry_run"] is True
    ids = [a["id"] for a in p["actions"]]
    assert "stage" in ids and "swap" in ids and "shortcut.write:start_menu" in ids


def test_version_derived_from_pe_when_omitted(make_app, run_json_cli):
    app = make_app(version=None, start_menu=False)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True
    assert r["version"] == "1.2.3.4"
    assert r["verification"]["ok"] is True
    check = next(c for c in r["verification"]["checks"] if c["id"] == "pe.version_matches")
    assert check["status"] == "pass"


def test_pe_version_mismatch_fails_preflight_before_swap(make_app, run_json_cli):
    app = make_app(version="9.9.9", start_menu=True)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 3 and r["ok"] is False
    assert r["error"]["code"] == "preflight_failed"
    failed = {c["id"] for c in r["error"]["details"]["checks"]}
    assert "pe.version_matches" in failed
    env = build_env(sandbox=str(app["sandbox"]))
    assert not (env.app_root(app["id"]) / "app").exists()
    assert load_state(env, app["id"]) is None
    assert not list(app["sandbox"].glob("**/*.lnk"))


def test_shortcut_icon_missing_small_sizes_fails_preflight(make_app, fixtures, run_json_cli):
    app = make_app(start_menu=True)
    bad_ico = app["root"] / "assets" / "bad.ico"
    icons.build_ico(fixtures["png"], bad_ico, sizes=[16, 256])
    shutil.copy2(bad_ico, app["root"] / "assets" / "icon.ico")
    shutil.copy2(bad_ico, app["root"] / "icon.ico")
    code, r = run_json_cli(_args(app, "install"))
    assert code == 3 and r["ok"] is False
    assert r["error"]["code"] == "preflight_failed"
    failed = {c["id"] for c in r["error"]["details"]["checks"]}
    assert "icon.shortcut_file" in failed or "icon.ico_sizes" in failed
    assert not (app["sandbox"] / "LocalAppData" / "Programs" / app["id"] / "app").exists()


def test_drift_is_reported_and_repaired(make_app, run_json_cli):
    app = make_app(start_menu=True)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0
    shortcut = Path(r["shortcuts"][0])
    shortcut.unlink()

    code, p = run_json_cli(_args(app, "plan"))
    assert code == 0 and p["changed"] is True
    assert any(a["id"] == "shortcut.write:start_menu" for a in p["actions"])

    code, s = run_json_cli(_args(app, "status"))
    assert s["shortcuts"][0]["exists"] is False and s["shortcuts"][0]["ok"] is False

    code, r2 = run_json_cli(_args(app, "install"))
    assert code == 0 and r2["changed"] is True and shortcut.is_file()
    assert r2["verification"]["ok"] is True

    # tamper with an installed payload file
    app_dir = Path(r["app_dir"])
    (app_dir / "version.txt").write_text("tampered", encoding="utf-8")
    code, v = run_json_cli(_args(app, "verify"))
    assert code == 3 and v["ok"] is False
    assert "files.hashes" in v["error"]["details"]["failed"]
    code, s = run_json_cli(_args(app, "status"))
    assert s["files"]["ok"] is False

    code, r3 = run_json_cli(_args(app, "install"))
    assert code == 0 and r3["changed"] is True
    assert (app_dir / "version.txt").read_text(encoding="utf-8") == "one"
    assert r3["verification"]["ok"] is True


def _rewrite_manifest(app: dict, old: str, new: str) -> None:
    p = Path(app["manifest"])
    text = p.read_text(encoding="utf-8")
    assert old in text
    p.write_text(text.replace(old, new), encoding="utf-8")


def test_update_keeps_previous_and_rollback_restores(make_app, run_json_cli):
    app = make_app(start_menu=True, description="Demo GUI app v1", data="one")
    code, r1 = run_json_cli(_args(app, "install"))
    assert code == 0 and r1["ok"] is True
    app_dir = Path(r1["app_dir"])
    install_dir = Path(r1["install_dir"])
    shortcut = Path(r1["shortcuts"][0])

    (app["root"] / "version.txt").write_text("two", encoding="utf-8")
    _rewrite_manifest(app, 'description = "Demo GUI app v1"', 'description = "Demo GUI app v2"')

    code, r2 = run_json_cli(_args(app, "update"))
    assert code == 0 and r2["ok"] is True and r2["changed"] is True, r2
    assert r2["previous_version"] == "1.2.3.4"
    assert (app_dir / "version.txt").read_text(encoding="utf-8") == "two"
    assert (install_dir / "previous" / "version.txt").read_text(encoding="utf-8") == "one"
    assert (install_dir / "previous" / ".app-publish.json").is_file()
    info = win_shell.shortcut_read(shortcut)
    assert info["description"] == "Demo GUI app v2"
    assert info["aumid"] == app["id"]

    env = build_env(sandbox=str(app["sandbox"]))
    state = load_state(env, app["id"])
    assert state is not None and state["previous"] is not None
    assert state["previous"]["payload"]["files"] is not None
    assert r2["verification"]["ok"] is True

    code, s = run_json_cli(_args(app, "status"))
    assert s["previous_available"] is True and s["previous_version"] == "1.2.3.4"

    code, rb = run_json_cli(_args(app, "rollback"))
    assert code == 0 and rb["ok"] is True and rb["changed"] is True, rb
    assert rb["to_version"] == "1.2.3.4" and rb["from_version"] == "1.2.3.4"
    assert (app_dir / "version.txt").read_text(encoding="utf-8") == "one"
    assert (install_dir / "previous" / "version.txt").read_text(encoding="utf-8") == "two"
    info2 = win_shell.shortcut_read(shortcut)
    assert info2["description"] == "Demo GUI app v1"
    assert rb["verification"]["ok"] is True
    key = rb and win_registry.read_value("HKCU", env.uninstall_key(app["id"])[1], "Comments")
    assert key is not None and key[0] == "Demo GUI app v1"

    # rolling back again toggles to v2 (the kept previous snapshot)
    code, rb2 = run_json_cli(_args(app, "rollback"))
    assert code == 0 and rb2["ok"] is True
    assert (app_dir / "version.txt").read_text(encoding="utf-8") == "two"
    assert win_shell.shortcut_read(shortcut)["description"] == "Demo GUI app v2"


def test_rollback_without_previous_is_a_clear_error(make_app, run_json_cli):
    app = make_app(start_menu=False)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0
    code, rb = run_json_cli(_args(app, "rollback"))
    assert code == 1 and rb["ok"] is False and rb["error"]["code"] == "no_previous_version"


def test_uninstall_preserves_data_dirs_unless_purged(make_app, run_json_cli):
    app = make_app(start_menu=True, extra_app=r"data_dirs = ['{appdata}\DemoData']")
    data_dir = app["sandbox"] / "AppData" / "DemoData"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "keep.txt").write_text("user data", encoding="utf-8")
    env = build_env(sandbox=str(app["sandbox"]))

    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True
    state = load_state(env, app["id"])
    assert state["data_dirs"] == [str(data_dir)]
    install_dir = Path(r["install_dir"])
    shortcut = Path(r["shortcuts"][0])
    assert install_dir.is_dir() and shortcut.is_file()

    code, d = run_json_cli(_args(app, "uninstall", "--dry-run"))
    assert code == 0 and d["dry_run"] is True and install_dir.is_dir()
    assert any(a["id"] == "files.remove" for a in d["actions"])

    code, u = run_json_cli(_args(app, "uninstall"))
    assert code == 0 and u["ok"] is True and u["complete"] is True, u
    assert u["leftovers"] == []
    assert not install_dir.exists() and not shortcut.exists()
    assert not Path(r["uninstaller"]).exists()
    assert load_state(env, app["id"]) is None
    hive, key = env.uninstall_key(app["id"])
    assert not win_registry.key_exists(hive, key)
    assert (data_dir / "keep.txt").is_file()  # preserved
    assert str(data_dir) in u["preserved"]["data_dirs"]

    # uninstall when not installed is an idempotent no-op
    code, u2 = run_json_cli(_args(app, "uninstall"))
    assert code == 0 and u2["ok"] is True and u2["changed"] is False

    # reinstall, then purge data dirs explicitly
    code, r2 = run_json_cli(_args(app, "install"))
    assert code == 0
    code, u3 = run_json_cli(_args(app, "uninstall", "--purge"))
    assert code == 0 and u3["ok"] is True and u3["complete"] is True
    assert not data_dir.exists()
    assert str(data_dir) in u3["removed"]["data_dirs"]


def test_generated_standalone_uninstaller_cleans_everything(make_app, run_json_cli):
    extra_windows = r"""[[windows.registry]]
key = 'Software\TestVendor\DemoApp'
value = 'InstallPath'
data = '{appdir}'
type = 'string'
"""
    app = make_app(start_menu=True, extra_windows=extra_windows)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True, r
    env = build_env(sandbox=str(app["sandbox"]))
    prefix = env.registry_sandbox
    install_dir = Path(r["install_dir"])
    shortcut = Path(r["shortcuts"][0])
    uninstaller = Path(r["uninstaller"])
    assert uninstaller.is_file()
    assert win_registry.read_value("HKCU", prefix + r"\Software\TestVendor\DemoApp", "InstallPath")[0] == str(Path(r["app_dir"]))

    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(uninstaller)],
        capture_output=True, text=True, timeout=90,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not install_dir.exists()
    assert not shortcut.exists()
    assert not win_registry.key_exists(env.uninstall_key(app["id"])[0], env.uninstall_key(app["id"])[1])
    assert not win_registry.key_exists("HKCU", prefix + r"\Software\TestVendor\DemoApp")
    assert load_state(env, app["id"]) is None
    deadline = time.monotonic() + 10
    while uninstaller.exists() and time.monotonic() < deadline:
        time.sleep(0.25)
    assert not uninstaller.exists(), "generated uninstaller should self-delete"


def test_desktop_and_startup_shortcuts_with_args(make_app, run_json_cli):
    extra_windows = """
desktop_shortcut = true
startup = true
shortcut_args = ["--minimized"]
"""
    app = make_app(start_menu=True, extra_windows=extra_windows)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True, r
    kinds = {Path(p).name for p in r["shortcuts"]}
    assert len(r["shortcuts"]) == 3
    paths = [Path(p) for p in r["shortcuts"]]
    env = build_env(sandbox=str(app["sandbox"]))
    assert str(env.desktop / "DemoGui.lnk") in r["shortcuts"]
    assert str(env.startup_folder / "DemoGui.lnk") in r["shortcuts"]
    for p in paths:
        info = win_shell.shortcut_read(p)
        assert info["exists"] is True
        assert info["arguments"] == "--minimized"
        assert info["aumid"] == app["id"]
    code, v = run_json_cli(_args(app, "verify"))
    assert code == 0 and v["ok"] is True
    code, u = run_json_cli(_args(app, "uninstall"))
    assert code == 0 and u["complete"] is True
    assert all(not p.exists() for p in paths)


def test_hooks_run_and_failures_are_structured(make_app, run_json_cli):
    marker = "hooked_install.txt"
    script = (
        "import os, pathlib; "
        "d = pathlib.Path(os.environ['APP_PUBLISH_STATE_DIR']); d.mkdir(parents=True, exist_ok=True); "
        f"(d / '{marker}').write_text(os.environ['APP_PUBLISH_VERSION'] + '|' + os.environ['APP_PUBLISH_ID'])"
    )
    hook_run = json.dumps([sys.executable, "-c", script])
    extra_top = "[[hooks]]\non = \"post_install\"\nrun = " + hook_run + "\nelevated = false\ntimeout_secs = 30\n"
    app = make_app(start_menu=False, extra_top=extra_top)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True, r
    env = build_env(sandbox=str(app["sandbox"]))
    assert (env.state_root / marker).read_text(encoding="utf-8") == "1.2.3.4|test.DemoGui"
    assert any(s["id"] == "hook:post_install" and s["status"] == "done" for s in r["steps"])

    # failing post_install hook surfaces structured error and leaves state consistent
    fail_script = "import sys; sys.stderr.write('boom'); sys.exit(7)"
    fail_manifest = make_app(start_menu=False, extra_top="[[hooks]]\non = \"post_install\"\nrun = " + json.dumps([sys.executable, "-c", fail_script]) + "\n")
    code, r = run_json_cli(_args(fail_manifest, "install"))
    assert code == 1 and r["ok"] is False and r["error"]["code"] == "hook_failed"
    assert r["error"]["details"]["returncode"] == 7
    assert "boom" in r["error"]["details"]["stderr"]
    # install state still exists and verification of files passes; next install retries hook
    env2 = build_env(sandbox=str(fail_manifest["sandbox"]))
    assert load_state(env2, fail_manifest["id"]) is not None


def test_install_launch_flag_starts_and_reports_pid(make_app, run_json_cli):
    app = make_app(start_menu=False, quit_args=["--quit"])
    try:
        code, r = run_json_cli(_args(app, "install", "--launch"))
        assert code == 0 and r["ok"] is True
        pid = r["launched"]["pid"]
        assert pid > 0 and processes.is_alive(pid)
        deadline = time.monotonic() + 10
        while not processes.windows_for_pid(pid) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert processes.windows_for_pid(pid)
    finally:
        for p in processes.pids_under(app["sandbox"] / "LocalAppData" / "Programs" / app["id"]):
            processes.terminate(p.pid)
        time.sleep(0.3)
