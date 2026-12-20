"""Manifest parsing, validation and payload expansion."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from app_publish import manifest as mf
from app_publish.errors import ManifestError


def make_project(tmp_path: Path, toml_text: str, files: dict[str, str] | None = None) -> Path:
    proj = tmp_path / "project"
    proj.mkdir(parents=True, exist_ok=True)
    for rel, text in (files or {"app.exe": "binary"}).items():
        p = proj / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    manifest = proj / "publish.toml"
    manifest.write_text(toml_text, encoding="utf-8")
    return manifest


BASE = """
schema = 1
[app]
id = "test.App"
name = "TestApp"
version = "1.0.0"
publisher = "Tester"
description = "Example"
kind = "gui"
launch = "app.exe"

[[payload]]
from = "app.exe"
to = "app.exe"
"""


def test_minimal_manifest_and_payload(tmp_path):
    p = make_project(tmp_path, BASE)
    man = mf.load_manifest(p)
    assert man.id == "test.App"
    assert man.exe_rel == "app.exe"
    assert man.publisher == "Tester"
    assert man.version == "1.0.0"
    files = mf.expand_payload(man)
    assert [f.dest for f in files] == ["app.exe"]
    assert files[0].size == 6
    assert files[0].sha256 == hashlib.sha256(b"binary").hexdigest()


def test_find_manifest_default_and_missing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ManifestError) as exc:
        mf.find_manifest(None)
    assert exc.value.code == "manifest_not_found"
    p = tmp_path / "publish.toml"
    p.write_text(BASE, encoding="utf-8")
    assert mf.find_manifest(None) == p.resolve()
    with pytest.raises(ManifestError):
        mf.find_manifest(tmp_path / "nope.toml")


def test_unknown_top_level_key_rejected(tmp_path):
    p = make_project(tmp_path, BASE + "\n[bogus]\nx = 1\n")
    with pytest.raises(ManifestError) as exc:
        mf.load_manifest(p)
    assert exc.value.code == "manifest_unknown_key"
    assert "bogus" in exc.value.details["unknown"]


def test_unknown_nested_key_rejected(tmp_path):
    p = make_project(tmp_path, BASE + "\n[windows]\nstart_menus = true\n")
    with pytest.raises(ManifestError) as exc:
        mf.load_manifest(p)
    assert exc.value.code == "manifest_unknown_key"


def test_bad_id_and_name_rejected(tmp_path):
    for bad in ['id = "bad id"\nname = "Ok"', 'id = "ok.Id"\nname = "Bad<Name>"']:
        text = BASE.replace('id = "test.App"\nname = "TestApp"', bad)
        p = make_project(tmp_path / hashlib.md5(bad.encode()).hexdigest(), text)
        with pytest.raises(ManifestError):
            mf.load_manifest(p)


def test_launch_must_be_in_payload(tmp_path):
    text = BASE.replace('launch = "app.exe"', 'launch = "missing.exe"')
    p = make_project(tmp_path, text)
    man = mf.load_manifest(p)
    with pytest.raises(ManifestError) as exc:
        mf.expand_payload(man)
    assert exc.value.code == "payload_missing_launch"


def test_payload_source_and_dest_escape_rejected(tmp_path):
    outside = tmp_path / "outside.exe"
    outside.write_text("secret", encoding="utf-8")
    bad_src = BASE + '\n[[payload]]\nfrom = "../outside.exe"\n'
    p = make_project(tmp_path / "a", bad_src)
    man = mf.load_manifest(p)
    with pytest.raises(ManifestError) as exc:
        mf.expand_payload(man)
    assert exc.value.code == "payload_invalid_source"
    bad_dst = BASE + '\n[[payload]]\nfrom = "app.exe"\nto = "../evil.exe"\n'
    p2 = make_project(tmp_path / "b", bad_dst)
    with pytest.raises(ManifestError):
        mf.load_manifest(p2)


def test_duplicate_dest_rejected(tmp_path):
    text = BASE + '\n[[payload]]\nfrom = "other.exe"\nto = "app.exe"\n'
    p = make_project(tmp_path, text, {"app.exe": "a", "other.exe": "b"})
    man = mf.load_manifest(p)
    with pytest.raises(ManifestError) as exc:
        mf.expand_payload(man)
    assert exc.value.code == "payload_duplicate"


def test_payload_sha256_verified(tmp_path):
    good = hashlib.sha256(b"binary").hexdigest()
    text = BASE.replace('to = "app.exe"', f'to = "app.exe"\nsha256 = "{good}"')
    p = make_project(tmp_path / "ok", text)
    man = mf.load_manifest(p)
    assert mf.expand_payload(man)[0].sha256 == good
    bad = "0" * 64
    text2 = BASE.replace('to = "app.exe"', f'to = "app.exe"\nsha256 = "{bad}"')
    p2 = make_project(tmp_path / "bad", text2)
    man2 = mf.load_manifest(p2)
    with pytest.raises(ManifestError) as exc:
        mf.expand_payload(man2)
    assert exc.value.code == "payload_hash_mismatch"


def test_pdb_excluded_by_default_for_folder_and_included_on_request(tmp_path):
    files = {"app.exe": "binary", "dist/helper.exe": "exe", "dist/core.dll": "dll", "dist/helper.pdb": "symbols", "dist/sub/x.pdb": "sym2"}
    text = BASE + '\n[[payload]]\nfrom = "dist"\nto = "."\n'
    p = make_project(tmp_path / "a", text, files)
    man = mf.load_manifest(p)
    dests = [f.dest for f in mf.expand_payload(man)]
    assert "helper.exe" in dests and "core.dll" in dests
    assert "helper.pdb" not in dests and "sub/x.pdb" not in dests

    text2 = BASE + '\n[[payload]]\nfrom = "dist"\nto = "."\ninclude_pdb = true\n'
    p2 = make_project(tmp_path / "b", text2, files)
    man2 = mf.load_manifest(p2)
    dests2 = [f.dest for f in mf.expand_payload(man2)]
    assert "helper.pdb" in dests2 and "sub/x.pdb" in dests2


def test_glob_payload_preserves_paths_under_base(tmp_path):
    files = {"dist/a.dll": "a", "dist/sub/b.dll": "b", "dist/c.pdb": "p", "app.exe": "x"}
    text = BASE + '\n[[payload]]\nfrom = "dist/**/*.dll"\nto = "libs"\n'
    p = make_project(tmp_path, text, files)
    man = mf.load_manifest(p)
    dests = sorted(f.dest for f in mf.expand_payload(man))
    assert dests == ["app.exe", "libs/a.dll", "libs/sub/b.dll"]


def test_empty_glob_rejected(tmp_path):
    text = BASE + '\n[[payload]]\nfrom = "dist/**/*.dll"\n'
    p = make_project(tmp_path, text, {"app.exe": "x"})
    man = mf.load_manifest(p)
    with pytest.raises(ManifestError) as exc:
        mf.expand_payload(man)
    assert exc.value.code == "payload_missing"


def test_firewall_validation_and_default_name(tmp_path):
    good = BASE + """
[[windows.firewall]]
direction = "inbound"
protocol = "tcp"
ports = [8770, 8771]
profile = "private"
"""
    p = make_project(tmp_path / "ok", good)
    man = mf.load_manifest(p)
    assert len(man.firewall) == 1
    rule = man.firewall[0]
    assert rule.name == "test.App-tcp-8770-8771-inbound"
    assert rule.ports == (8770, 8771)
    for bad_extra in (
        '\n[[windows.firewall]]\naction = "block"\nports = [80]\n',
        '\n[[windows.firewall]]\nprotocol = "udp"\n',
        '\n[[windows.firewall]]\nports = [70000]\n',
        '\n[[windows.firewall]]\nports = [80]\nprofile = "work"\n',
    ):
        p2 = make_project(tmp_path / hashlib.md5(bad_extra.encode()).hexdigest(), BASE + bad_extra)
        with pytest.raises(ManifestError):
            mf.load_manifest(p2)


def test_firewall_display_name_and_smoke_window_title(tmp_path):
    text = BASE + """
[[windows.firewall]]
direction = "inbound"
protocol = "tcp"
ports = [8770]
profile = "private"
display_name = "Friendly LAN Rule"

[verify]
smoke_window_title = "Main"
"""
    man = mf.load_manifest(make_project(tmp_path / "ok", text))
    assert man.firewall[0].display_name == "Friendly LAN Rule"
    assert man.firewall[0].name == "test.App-tcp-8770-inbound"
    assert man.verify.smoke_window_title == "Main"
    plain = mf.load_manifest(make_project(tmp_path / "default", BASE + '\n[[windows.firewall]]\nprotocol = "tcp"\nports = [80]\n'))
    assert plain.firewall[0].display_name == plain.firewall[0].name
    bad = BASE + '\n[[windows.firewall]]\nprotocol = "tcp"\nports = [80]\ndisplay_name = "' + "x" * 121 + '"\n'
    with pytest.raises(ManifestError):
        mf.load_manifest(make_project(tmp_path / "bad", bad))
    bad_verify = BASE + '\n[verify]\nsmoke_window_title = ""\n'
    with pytest.raises(ManifestError):
        mf.load_manifest(make_project(tmp_path / "badverify", bad_verify))


def test_registry_validation_and_types(tmp_path):
    extra = """
[[windows.registry]]
key = 'Software\\Test\\Key'
value = "(Default)"
data = '{appdir}\\tool.dll'
type = "string"

[[windows.registry]]
key = 'Software\\Test\\Key'
value = "Flags"
data = 7
type = "dword"

[[windows.registry]]
key = 'Software\\Test\\Key'
value = "List"
data = ["a", "b"]
type = "multi_string"
"""
    p = make_project(tmp_path, BASE + extra)
    man = mf.load_manifest(p)
    assert man.registry[0].value == ""
    assert man.registry[0].data == r"{appdir}\tool.dll"
    assert man.registry[1].data == 7
    assert man.registry[2].data == ["a", "b"]

    bad = BASE + '\n[[windows.registry]]\nkey = "X"\nvalue = "N"\ndata = true\ntype = "dword"\n'
    p2 = make_project(tmp_path / "bad", bad)
    with pytest.raises(ManifestError):
        mf.load_manifest(p2)


def test_quit_forms_and_tokens(tmp_path):
    p = make_project(tmp_path / "a", BASE.replace('launch = "app.exe"', 'launch = "app.exe"\nquit = ["--quit"]'))
    man = mf.load_manifest(p)
    assert man.quit_args == ("--quit",)
    assert man.quit_timeout_secs == 8.0
    p2 = make_project(tmp_path / "b", BASE.replace('launch = "app.exe"', 'launch = "app.exe"\nquit = { args = ["--exit"], timeout_secs = 3 }'))
    man2 = mf.load_manifest(p2)
    assert man2.quit_args == ("--exit",) and man2.quit_timeout_secs == 3.0

    bad_token = make_project(tmp_path / "c", BASE.replace('launch = "app.exe"', 'launch = "app.exe"\nworking_dir = "{bogus}"'))
    with pytest.raises(ManifestError) as exc:
        mf.load_manifest(bad_token)
    assert exc.value.code == "manifest_unknown_token"


def test_shortcut_icon_must_be_in_payload(tmp_path):
    text = BASE.replace('launch = "app.exe"', 'launch = "app.exe"')
    text = text.replace("[[payload]]", "[windows]\nshortcut_icon = \"missing.ico\"\n\n[[payload]]")
    p = make_project(tmp_path, text)
    man = mf.load_manifest(p)
    with pytest.raises(ManifestError) as exc:
        mf.expand_payload(man)
    assert exc.value.code == "payload_missing_icon"


def test_reserved_marker_name_rejected(tmp_path):
    text = BASE + '\n[[payload]]\nfrom = "app.exe"\nto = ".app-publish.json"\n'
    p = make_project(tmp_path, text)
    man = mf.load_manifest(p)
    with pytest.raises(ManifestError) as exc:
        mf.expand_payload(man)
    assert exc.value.code == "payload_reserved_name"


def test_hooks_and_verify_validation(tmp_path):
    good = BASE + """
[[hooks]]
on = "post_install"
run = ["powershell.exe", "-File", "scripts\\\\after.ps1"]
elevated = false
timeout_secs = 30

[verify]
smoke_args = ["--version"]
expect_exit = true
smoke_timeout_ms = 2000
"""
    p = make_project(tmp_path / "ok", good)
    man = mf.load_manifest(p)
    assert man.hooks[0].on == "post_install"
    assert man.verify.smoke_args == ("--version",)
    assert man.verify.expect_exit is True
    bad = BASE + '\n[[hooks]]\non = "during_lunch"\nrun = ["x"]\n'
    p2 = make_project(tmp_path / "bad", bad)
    with pytest.raises(ManifestError):
        mf.load_manifest(p2)
