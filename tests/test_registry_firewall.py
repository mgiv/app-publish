"""Declared registry capabilities, firewall planning/elevation, machine scope and locks."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from app_publish import win_registry
from app_publish.environment import build_env
from app_publish.planning import _parse_ports, firewall_rule_mismatches
from app_publish.state import load_state


def _args(app: dict, cmd: str, *extra: str) -> list[str]:
    return [cmd, "--manifest", str(app["manifest"]), "--sandbox", str(app["sandbox"]), *extra]


REGISTRY_EXTRA = r"""[[windows.registry]]
key = 'Software\TestVendor\DemoApp'
value = ''
data = '{appdir}\DemoGui.exe'
type = 'string'

[[windows.registry]]
key = 'Software\TestVendor\DemoApp'
value = 'Flags'
data = 7
type = 'dword'

[[windows.registry]]
key = 'Software\TestVendor\DemoApp\Sub'
value = 'Mode'
data = 'fast'
type = 'expand_string'

[[windows.registry]]
key = 'Software\TestVendor\DemoApp\Sub'
value = 'List'
data = ['a', 'b']
type = 'multi_string'
"""


def test_registry_capability_write_verify_repair_remove(make_app, run_json_cli):
    app = make_app(start_menu=True, extra_windows=REGISTRY_EXTRA)
    code, r = run_json_cli(_args(app, "install"))
    assert code == 0 and r["ok"] is True, r
    env = build_env(sandbox=str(app["sandbox"]))
    prefix = env.registry_sandbox
    key = prefix + r"\Software\TestVendor\DemoApp"
    sub = key + r"\Sub"
    assert win_registry.read_value("HKCU", key, "") == (str(Path(r["app_dir"]) / "DemoGui.exe"), "string")
    assert win_registry.read_value("HKCU", key, "Flags") == (7, "dword")
    assert win_registry.read_value("HKCU", sub, "Mode") == ("fast", "expand_string")
    assert win_registry.read_value("HKCU", sub, "List") == (["a", "b"], "multi_string")
    assert r["verification"]["ok"] is True
    reg_checks = [c for c in r["verification"]["checks"] if c["id"] == "registry.values"]
    assert reg_checks and reg_checks[0]["status"] == "pass"

    code, s = run_json_cli(_args(app, "status"))
    assert code == 0 and s["registry"]["ok"] is True

    # tamper -> verify fails, plan wants a write, install repairs it without re-staging payload
    win_registry.write_value("HKCU", key, "Flags", 9, "dword")
    code, v = run_json_cli(_args(app, "verify"))
    assert code == 3 and v["ok"] is False and "registry.values" in v["error"]["details"]["failed"]
    code, p = run_json_cli(_args(app, "plan"))
    assert code == 0 and p["changed"] is True
    assert any(a["id"].startswith("registry.write:") for a in p["actions"])
    code, r2 = run_json_cli(_args(app, "install"))
    assert code == 0 and r2["changed"] is True and r2["ok"] is True
    assert win_registry.read_value("HKCU", key, "Flags") == (7, "dword")
    assert not any(s["id"] == "swap" for s in r2["steps"])

    code, u = run_json_cli(_args(app, "uninstall"))
    assert code == 0 and u["ok"] is True and u["complete"] is True, u
    assert not win_registry.key_exists("HKCU", sub)
    assert not win_registry.key_exists("HKCU", key)


FIREWALL_EXTRA = r"""[[windows.firewall]]
name = "DemoGui-LAN-TCP-8770"
direction = "inbound"
protocol = "tcp"
ports = [8770, 8771]
profile = "private"
description = "Test private LAN rule"
"""


def test_firewall_plan_elevation_and_skip_elevated(make_app, run_json_cli):
    app = make_app(start_menu=True, extra_windows=FIREWALL_EXTRA)
    env = build_env(sandbox=str(app["sandbox"]))

    code, p = run_json_cli(_args(app, "plan"))
    assert code == 0 and p["ok"] is True
    assert p["needs_elevation"] is True
    assert "firewall rules" in p["elevation_reasons"]
    fw_action = next(a for a in p["actions"] if a["id"] == "firewall.ensure")
    assert fw_action["elevation"] == "elevated"
    assert fw_action["details"]["rules"][0]["name"] == "DemoGui-LAN-TCP-8770"

    code, r = run_json_cli(_args(app, "install"))
    assert code == 4 and r["ok"] is False
    assert r["error"]["code"] == "elevation_required"
    assert "firewall rules" in r["error"]["details"]["reasons"]
    assert not env.app_root(app["id"]).exists()

    code, r = run_json_cli(_args(app, "install", "--skip-elevated"))
    assert code == 0 and r["ok"] is True, r
    assert [x["id"] for x in r["pending_elevated"]] == ["firewall"]
    assert any("firewall step pending" in w for w in r["warnings"])
    fw_check = next(c for c in r["verification"]["checks"] if c["id"] == "firewall.rules")
    assert fw_check["status"] == "skip"
    assert r["verification"]["ok"] is True

    code, s = run_json_cli(_args(app, "status"))
    assert code == 0 and s["pending_elevated"] and s["firewall"]["rules"] == ["DemoGui-LAN-TCP-8770"]
    assert s["firewall"]["status"] == "not_checked_sandbox"

    install_dir = Path(r["install_dir"])
    code, u = run_json_cli(_args(app, "uninstall"))
    assert code == 4 and u["ok"] is False and u["error"]["code"] == "elevation_required"
    assert install_dir.is_dir()
    code, u = run_json_cli(_args(app, "uninstall", "--skip-elevated"))
    assert code == 0 and u["ok"] is True and u["complete"] is False
    assert [x["id"] for x in u["pending_elevated"]] == ["firewall"]
    assert not install_dir.exists()


def test_firewall_rule_matching_unit():
    desired = {
        "name": "r", "direction": "inbound", "action": "allow", "protocol": "tcp",
        "ports": [8770, 8771], "profile": "private", "description": "x",
    }
    exe = r"C:\Apps\Demo\demo.exe"
    good = {
        "name": "r", "exists": True, "enabled": "True", "action": "Allow", "direction": "Inbound",
        "protocol": "TCP", "profile": "Private", "local_port": "8770,8771", "program": r"c:\apps\demo\DEMO.EXE",
    }
    assert firewall_rule_mismatches(good, desired, exe) == []
    for key, val, expected in [
        ("enabled", "False", "enabled"),
        ("action", "Block", "action"),
        ("direction", "Outbound", "direction"),
        ("protocol", "UDP", "protocol"),
        ("profile", "Public", "profile"),
        ("local_port", "8770", "ports"),
        ("program", r"C:\Other\demo.exe", "program"),
    ]:
        bad = dict(good)
        bad[key] = val
        assert expected in firewall_rule_mismatches(bad, desired, exe)
    assert firewall_rule_mismatches({"exists": False}, desired, exe) == ["missing"]
    assert _parse_ports("8770,8771") == (8770, 8771)
    assert _parse_ports("Any") == ()
    assert _parse_ports("8000-8002") == (8000, 8001, 8002)


def test_firewall_display_name_mismatch_unit():
    desired = {
        "name": "r", "display_name": "Friendly", "direction": "inbound", "action": "allow",
        "protocol": "tcp", "ports": [8770], "profile": "private", "description": "x",
    }
    exe = r"C:\Apps\Demo\demo.exe"
    good = {
        "name": "r", "exists": True, "enabled": "True", "action": "Allow", "direction": "Inbound",
        "protocol": "TCP", "profile": "Private", "local_port": "8770", "program": exe, "display_name": "Friendly",
    }
    assert firewall_rule_mismatches(good, desired, exe) == []
    assert "display_name" in firewall_rule_mismatches(dict(good, display_name="r"), desired, exe)


def test_firewall_display_name_flows_into_plan_and_state(make_app, run_json_cli):
    extra = '[[windows.firewall]]\nname = "Demo-8770"\ndisplay_name = "Demo Friendly"\nprotocol = "tcp"\nports = [8770]\nprofile = "private"\n'
    app = make_app(start_menu=True, extra_windows=extra)
    code, p = run_json_cli(_args(app, "plan"))
    assert code == 0 and p["ok"] is True
    fw = next(a for a in p["actions"] if a["id"] == "firewall.ensure")
    assert fw["details"]["rules"][0]["display_name"] == "Demo Friendly"
    code, r = run_json_cli(_args(app, "install", "--skip-elevated"))
    assert code == 0 and r["ok"] is True, r
    env = build_env(sandbox=str(app["sandbox"]))
    state = load_state(env, app["id"])
    assert state["firewall"]["rules"][0]["display_name"] == "Demo Friendly"


def test_machine_scope_plan_and_sandbox_rejection(make_app, run_json_cli):
    app = make_app(start_menu=True)
    p = Path(app["manifest"])
    p.write_text(p.read_text(encoding="utf-8").replace('scope = "user"', 'scope = "machine"'), encoding="utf-8")

    code, plan = run_json_cli(["plan", "--manifest", str(p)])
    assert code == 0 and plan["ok"] is True
    assert "windows.scope = machine (all-users install)" in plan["elevation_reasons"]
    arp = next(a for a in plan["actions"] if a["id"] == "arp.write")
    assert arp["elevation"] == "elevated"

    code, err = run_json_cli(["plan", "--manifest", str(p), "--sandbox", str(app["sandbox"])])
    assert code == 2 and err["ok"] is False and err["error"]["code"] == "usage"


def test_per_app_lock_blocks_and_stale_lock_recovers(make_app, run_json_cli):
    app = make_app(start_menu=False)
    env = build_env(sandbox=str(app["sandbox"]))
    env.lock_dir.mkdir(parents=True, exist_ok=True)
    lock = env.lock_dir / f"{app['id']}.lock"
    lock.write_text(json.dumps({"pid": os.getpid(), "command": "other", "token": "abc", "created_at": "now", "created_unix": time.time()}), encoding="utf-8")

    code, r = run_json_cli(_args(app, "install"))
    assert code == 5 and r["ok"] is False and r["error"]["code"] == "locked"
    assert r["error"]["details"]["holder"]["pid"] == os.getpid()
    assert not env.app_root(app["id"]).exists()

    # a lock whose owner is not alive is treated as stale and replaced
    lock.write_text(json.dumps({"pid": 0, "command": "dead", "token": "abc", "created_unix": time.time() - 10}), encoding="utf-8")
    code, ok = run_json_cli(_args(app, "install"))
    assert code == 0 and ok["ok"] is True
    assert not lock.exists()
