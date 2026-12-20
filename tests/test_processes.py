"""Running-app safety, graceful quit hooks, CLI PATH and smoke tests."""

from __future__ import annotations

import os
import shutil
import socket
import time
from pathlib import Path

from app_publish import processes, win_registry
from app_publish.environment import build_env


def _args(app: dict, cmd: str, *extra: str) -> list[str]:
    return [cmd, "--manifest", str(app["manifest"]), "--sandbox", str(app["sandbox"]), *extra]


def _cleanup_under(path: Path) -> None:
    if not path.exists():
        return
    for p in processes.pids_under(path):
        processes.terminate(p.pid)
    deadline = time.monotonic() + 5
    while processes.pids_under(path) and time.monotonic() < deadline:
        time.sleep(0.1)


def test_running_app_blocks_update_without_quit_hook_then_force_replaces(make_app, run_json_cli, start_gui):
    app = make_app(start_menu=True, data="one")
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True
    app_dir = Path(r["app_dir"])
    install_dir = Path(r["install_dir"])
    proc = start_gui(app_dir / "DemoGui.exe", app_dir)
    try:
        (app["root"] / "version.txt").write_text("two", encoding="utf-8")
        code, fail = run_json_cli(_args(app, "install"))
        assert code == 6 and fail["ok"] is False
        assert fail["error"]["code"] == "app_running"
        assert fail["error"]["details"]["blockers"][0]["code"] == "app_running"
        pids = [p["pid"] for p in fail["error"]["details"]["blockers"][0]["details"]["processes"]]
        assert proc.pid in pids
        # nothing was replaced
        assert (app_dir / "version.txt").read_text(encoding="utf-8") == "one"
        assert not (install_dir / "previous").exists()
        assert processes.is_alive(proc.pid)

        code, p = run_json_cli(_args(app, "plan"))
        assert code == 0 and p["changed"] is True and p["applicable"] is False
        assert p["blockers"][0]["code"] == "app_running"
        assert any(a["id"] == "quit" and a["elevation"] == "user" for a in p["actions"])
        assert p["running_processes"] and p["running_processes"][0]["pid"] == proc.pid

        code, ok = run_json_cli(_args(app, "install", "--force"))
        assert code == 0 and ok["ok"] is True and ok["changed"] is True, ok
        assert (app_dir / "version.txt").read_text(encoding="utf-8") == "two"
        assert proc.wait(timeout=8) is not None
        quit_step = next(s for s in ok["steps"] if s["id"] == "quit")
        assert quit_step["status"] == "done" and quit_step["detail"]["terminated"]
        assert ok["verification"]["ok"] is True
    finally:
        if proc.poll() is None:
            processes.terminate(proc.pid)
            try:
                proc.wait(timeout=5)
            except Exception:
                pass


def test_graceful_quit_hook_replaces_running_tray_app(make_app, run_json_cli, start_gui):
    app = make_app(start_menu=True, quit_args=["--quit"], data="one")
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0
    app_dir = Path(r["app_dir"])
    proc = start_gui(app_dir / "DemoGui.exe", app_dir)
    try:
        (app["root"] / "version.txt").write_text("two", encoding="utf-8")
        code, ok = run_json_cli(_args(app, "install"))
        assert code == 0 and ok["ok"] is True and ok["changed"] is True, ok
        quit_step = next(s for s in ok["steps"] if s["id"] == "quit")
        assert quit_step["status"] == "done"
        assert quit_step["detail"]["quit_attempted"] is True
        assert quit_step["detail"]["terminated"] == []
        assert proc.wait(timeout=8) is not None
        assert (app_dir / "version.txt").read_text(encoding="utf-8") == "two"
        assert ok["verification"]["ok"] is True
    finally:
        if proc.poll() is None:
            processes.terminate(proc.pid)


def test_force_never_kills_same_name_process_outside_install_dir(make_app, run_json_cli, start_gui, tmp_path, fixtures):
    app = make_app(start_menu=True, data="one")
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0
    other_dir = tmp_path / "someone_elses_copy"
    other_dir.mkdir()
    other_exe = other_dir / "DemoGui.exe"
    shutil.copy2(fixtures["gui"], other_exe)
    other_proc = start_gui(other_exe, other_dir)
    try:
        (app["root"] / "version.txt").write_text("two", encoding="utf-8")
        code, ok = run_json_cli(_args(app, "install", "--force"))
        assert code == 0 and ok["ok"] is True
        assert other_proc.poll() is None
        assert processes.is_alive(other_proc.pid)
        assert processes.windows_for_pid(other_proc.pid)
    finally:
        if other_proc.poll() is None:
            processes.terminate(other_proc.pid)
            try:
                other_proc.wait(timeout=5)
            except Exception:
                pass


def test_cli_kind_path_entry_smoke_and_uninstall(make_app, run_json_cli):
    app = make_app(
        app_id="test.DemoCli",
        name="DemoCli",
        kind="cli",
        launch="DemoCli.exe",
        exe="cli",
        start_menu=False,
        add_to_path=True,
        description="CLI demo",
        console="require-console",
        verify_toml='smoke_args = ["--version"]\nexpect_exit = true\nsmoke_timeout_ms = 8000',
    )
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True, r
    assert r["shortcuts"] == []
    env = build_env(sandbox=str(app["sandbox"]))
    env_hive, env_key = env.environment_key()
    entries, _ = win_registry.get_path_entries(env_hive, env_key)
    assert r["app_dir"] in entries

    code, s = run_json_cli(_args(app, "status"))
    assert code == 0 and s["path"]["present"] is True and s["path"]["entry"] == r["app_dir"]
    assert s["shortcuts"] == []
    # no shortcuts declared, so verify is still clean
    code, v = run_json_cli(_args(app, "verify"))
    assert code == 0 and v["ok"] is True

    code, vs = run_json_cli(_args(app, "verify", "--smoke"))
    assert code == 0 and vs["ok"] is True, vs
    smoke = vs["smoke"]
    assert smoke["attempted"] is True and smoke["pass"] is True
    assert smoke["expect_exit"] is True and smoke["exit_code"] == 0 and smoke["cleaned_up"] is True
    assert any(c["id"] == "smoke.exit" and c["status"] == "pass" for c in vs["checks"])

    code, u = run_json_cli(_args(app, "uninstall"))
    assert code == 0 and u["ok"] is True and u["complete"] is True
    entries_after, _ = win_registry.get_path_entries(env_hive, env_key)
    assert r["app_dir"] not in entries_after


def test_source_verify_and_smoke_do_not_install(make_app, run_json_cli):
    app = make_app(version=None, start_menu=False, quit_args=["--quit"], verify_toml="smoke_timeout_ms = 6000")
    env = build_env(sandbox=str(app["sandbox"]))
    code, v = run_json_cli(_args(app, "verify", "--source"))
    assert code == 0 and v["ok"] is True and v["scope"] == "source", v
    ids = {c["id"] for c in v["checks"]}
    assert {"files.present", "files.hashes", "pe.version_matches", "icon.ico_sizes", "icon.shortcut_file"} <= ids
    assert v["smoke"] is None
    assert not env.app_root(app["id"]).exists()

    code, vs = run_json_cli(_args(app, "verify", "--source", "--smoke"))
    assert code == 0 and vs["ok"] is True, vs
    smoke = vs["smoke"]
    assert smoke["attempted"] is True and smoke["pass"] is True and smoke["scope"] == "source"
    assert smoke["window_detected"] is True and smoke["cleaned_up"] is True
    assert any(c["id"] == "smoke.window" and c["status"] == "pass" for c in vs["checks"])
    assert not env.app_root(app["id"]).exists()
    assert not env.staging_verify_dir.exists()


def test_installed_gui_smoke_detects_window_and_cleans_up(make_app, run_json_cli):
    app = make_app(start_menu=False, quit_args=["--quit"], verify_toml="smoke_timeout_ms = 8000")
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True
    app_dir = Path(r["app_dir"])
    code, v = run_json_cli(_args(app, "verify", "--smoke"))
    assert code == 0 and v["ok"] is True, v
    smoke = v["smoke"]
    assert smoke["attempted"] is True and smoke["pass"] is True and smoke["scope"] == "installed"
    assert smoke["window_detected"] is True and smoke["alive"] is True and smoke["cleaned_up"] is True
    assert smoke["windows"][0]["title"] == "AppPublish Demo"
    assert any(c["id"] == "smoke.cleanup" and c["status"] == "pass" for c in v["checks"])
    assert processes.pids_under(r["install_dir"]) == []


def test_smoke_window_title_assertion_and_ordering(make_app, run_json_cli):
    from app_publish.verification import order_windows

    ordered = order_windows(
        [
            {"title": "Notepad", "class": "Notepad"},
            {"title": "Rune Event Target", "class": "Rune Thread Event Target"},
            {"title": "MFTree", "class": "RuneWindow"},
            {"title": "", "class": "Hidden"},
        ],
        "MFTree",
    )
    assert [w["title"] for w in ordered] == ["MFTree", "Notepad", "Rune Event Target", ""]
    ordered2 = order_windows(
        [
            {"title": "Rune Event Target", "class": "Rune Thread Event Target"},
            {"title": "Main Window", "class": "W"},
        ],
        None,
    )
    assert ordered2[0]["title"] == "Main Window"

    app = make_app(start_menu=False, quit_args=["--quit"], verify_toml='smoke_timeout_ms = 6000\nsmoke_window_title = "AppPublish Demo"')
    code, v = run_json_cli(_args(app, "verify", "--source", "--smoke"))
    assert code == 0 and v["ok"] is True, v
    assert v["smoke"]["primary_window"]["title"] == "AppPublish Demo"
    assert v["smoke"]["window_title_matched"] is True
    check = next(c for c in v["checks"] if c["id"] == "smoke.window_title")
    assert check["status"] == "pass"

    wrong = make_app(start_menu=False, quit_args=["--quit"], verify_toml='smoke_timeout_ms = 6000\nsmoke_window_title = "Not The Title"')
    code, v2 = run_json_cli(_args(wrong, "verify", "--source", "--smoke"))
    assert code == 3 and v2["ok"] is False
    fail = next(c for c in v2["checks"] if c["id"] == "smoke.window_title")
    assert fail["status"] == "fail"


def test_port_listeners_reports_owner_process():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    try:
        port = listener.getsockname()[1]
        found = processes.port_listeners([port])
        assert any(x["port"] == port and x["pid"] == os.getpid() and x["protocol"] == "tcp" for x in found)
        assert found[0]["exe"]
    finally:
        listener.close()


def test_installed_gui_smoke_without_quit_hook_terminates_only_its_pid(make_app, run_json_cli):
    app = make_app(start_menu=False, verify_toml="smoke_timeout_ms = 6000")
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0
    code, v = run_json_cli(_args(app, "verify", "--smoke"))
    assert code == 0 and v["ok"] is True, v
    smoke = v["smoke"]
    assert smoke["window_detected"] is True and smoke["cleaned_up"] is True
    assert processes.pids_under(r["install_dir"]) == []
