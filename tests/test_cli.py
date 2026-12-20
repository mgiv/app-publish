"""CLI surface: error envelopes, exit codes, human output, --build, isolation."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from app_publish import win_registry
from app_publish.environment import build_env


def _args(app: dict, cmd: str, *extra: str) -> list[str]:
    return [cmd, "--manifest", str(app["manifest"]), "--sandbox", str(app["sandbox"]), *extra]


def test_manifest_errors_are_structured_json(make_app, run_json_cli, tmp_path, monkeypatch):
    app = make_app(start_menu=False)
    p = Path(app["manifest"])
    p.write_text(p.read_text(encoding="utf-8") + "\n[bogus]\nx = 1\n", encoding="utf-8")
    code, r = run_json_cli(_args(app, "plan"))
    assert code == 2 and r["ok"] is False
    assert r["error"]["code"] == "manifest_unknown_key"
    assert r["exit_code"] == 2 and r["command"] == "plan"

    code, r = run_json_cli(["plan", "--manifest", str(tmp_path / "missing.toml")])
    assert code == 2 and r["error"]["code"] == "manifest_not_found"

    monkeypatch.chdir(tmp_path)
    code, r = run_json_cli(["plan"])
    assert code == 2 and r["error"]["code"] == "manifest_not_found"

    bad = tmp_path / "bad.toml"
    bad.write_text("this is [not toml\n", encoding="utf-8")
    code, r = run_json_cli(["plan", "--manifest", str(bad)])
    assert code == 2 and r["error"]["code"] == "manifest_parse_error"


def test_human_output_is_concise_and_works_for_all_commands(make_app, run):
    app = make_app(start_menu=True)
    manifest = str(app["manifest"])
    sandbox = str(app["sandbox"])

    code, out, err = run(["plan", "--manifest", manifest, "--sandbox", sandbox])
    assert code == 0 and app["name"] in out and "actions:" in out and "Stage" in out

    code, out, err = run(["install", "--manifest", manifest, "--sandbox", sandbox])
    assert code == 0 and "DemoGui 1.2.3.4: installed" in out
    assert "verification: ok" in out and "shortcut:" in out

    code, out, err = run(["install", "--manifest", manifest, "--sandbox", sandbox])
    assert code == 0 and "already installed and current" in out

    code, out, err = run(["status", "--manifest", manifest, "--sandbox", sandbox])
    assert code == 0 and "installed at" in out and "Apps & Features" in out

    code, out, err = run(["verify", "--manifest", manifest, "--sandbox", sandbox])
    assert code == 0 and "verify (installed): OK" in out and "[ok] files.hashes" in out

    code, out, err = run(["uninstall", "--manifest", manifest, "--sandbox", sandbox])
    assert code == 0 and "uninstalled DemoGui 1.2.3.4" in out

    # human error goes to stderr with a hint
    code, out, err = run(["plan", "--manifest", str(app["root"] / "nope.toml")])
    assert code == 2 and out == "" and "manifest_not_found" in err


def test_build_requires_config_and_surfaces_failures(make_app, run_json_cli):
    app = make_app(start_menu=False)
    code, r = run_json_cli(_args(app, "install", "--build"))
    assert code == 2 and r["ok"] is False and r["error"]["code"] == "build_not_defined"

    p = Path(app["manifest"])
    text = p.read_text(encoding="utf-8")
    fail_cmd = [sys.executable, "-c", "import sys; print('bad build output'); sys.exit(3)"]
    p.write_text(text.replace('[source]\nroot = "."', '[source]\nroot = "."\nbuild = ' + json.dumps(fail_cmd)), encoding="utf-8")
    code, r = run_json_cli(_args(app, "install", "--build"))
    assert code == 1 and r["ok"] is False and r["error"]["code"] == "build_failed"
    assert r["error"]["details"]["returncode"] == 3
    assert "bad build output" in r["error"]["details"]["stdout"]
    env = build_env(sandbox=str(app["sandbox"]))
    assert not env.app_root(app["id"]).exists()


def test_build_runs_before_payload_expansion(make_app, run_json_cli):
    app = make_app(start_menu=False)
    p = Path(app["manifest"])
    text = p.read_text(encoding="utf-8")
    ok_cmd = [sys.executable, "-c", "open('built.txt', 'w', encoding='utf-8').write('ok')"]
    text = text.replace('[source]\nroot = "."', '[source]\nroot = "."\nbuild = ' + json.dumps(ok_cmd))
    text += '\n[[payload]]\nfrom = "built.txt"\nto = "built.txt"\n'
    p.write_text(text, encoding="utf-8")
    code, r = run_json_cli(_args(app, "install", "--build"))
    assert code == 0 and r["ok"] is True, r
    assert r["build"]["returncode"] == 0
    assert (Path(r["app_dir"]) / "built.txt").read_text(encoding="utf-8") == "ok"
    assert r["verification"]["ok"] is True


def test_sandbox_never_touches_real_shell_or_registry(make_app, run_json_cli):
    uid = f"test.Sandbox{os.getpid()}"
    name = f"APSandbox{os.getpid()}"
    app = make_app(app_id=uid, name=name, start_menu=True)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True
    real_env = build_env()
    assert not (real_env.start_menu / f"{name}.lnk").exists()
    assert not win_registry.key_exists("HKCU", rf"Software\Microsoft\Windows\CurrentVersion\Uninstall\{uid}")
    # and the sandboxed shortcut does exist
    assert Path(r["shortcuts"][0]).is_file()
    assert str(app["sandbox"]).lower() in r["shortcuts"][0].lower()


def test_elevation_required_hint_without_elevate(make_app, run_json_cli):
    app = make_app(start_menu=False, extra_windows='[[windows.firewall]]\nprotocol = "tcp"\nports = [8787]\n')
    code, r = run_json_cli(_args(app, "install"))
    assert code == 4 and r["ok"] is False
    assert r["error"]["code"] == "elevation_required"
    assert any("--elevate" in h for h in r["error"].get("hints", []))
