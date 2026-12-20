"""PE resource parsing, version normalization and icon pipeline."""

from __future__ import annotations

from pathlib import Path

from app_publish import icons, pe
from app_publish.util import numeric_version, versions_match


def test_fixture_pe_metadata(fixtures):
    info = pe.parse_pe(fixtures["gui"])
    assert info is not None and info.is_pe
    assert info.arch == "x64"
    assert info.subsystem_kind == "gui"
    assert info.has_icon_group is True
    assert {16, 32, 48, 256}.issubset(set(info.icon_sizes))
    assert info.has_version_info is True
    assert info.file_version == "1.2.3.4"
    assert info.version_strings.get("ProductName") == "DemoGui"
    cli = pe.parse_pe(fixtures["cli"])
    assert cli is not None and cli.subsystem_kind == "console"
    assert cli.file_version == "1.2.3.4"


def test_non_pe_returns_none(fixtures):
    assert pe.parse_pe(fixtures["png"]) is None
    assert pe.is_pe_file(fixtures["png"]) is False
    assert pe.is_pe_file(fixtures["gui"]) is True
    assert pe.parse_pe(fixtures["dir"] / "missing.exe") is None


def test_versions_match_tolerates_trailing_zeros():
    assert versions_match("0.1.0", "0.1.0") is True
    assert versions_match("0.1.0", "0.1.0.0") is True
    assert versions_match("2.2.0", "2.2.0.0") is True
    assert versions_match("1.2.3.4", "1.2.3.4") is True
    assert versions_match("2.2.0", "1.0.0.0") is False
    assert versions_match("1.0.0", "1.0.1.0") is False
    assert versions_match("", "1.0.0") is False
    assert numeric_version("10.0.26100.1 (WinBuild.160101.0800)") == [10, 0, 26100, 1]


def test_ico_build_uses_dib_small_and_png_256(fixtures, tmp_path):
    out = tmp_path / "built.ico"
    info = icons.build_ico(fixtures["png"], out)
    assert info["sizes"] == list(icons.DEFAULT_SIZES)
    entries = icons.read_ico(out)
    by_size = {e.width: e for e in entries}
    assert by_size[256].is_png is True
    for s in (16, 20, 24, 32, 40, 48, 64, 128):
        assert by_size[s].is_png is False
        assert by_size[s].bit_count == 32
        assert by_size[s].width == by_size[s].height == s
    health = icons.ico_health(out)
    assert health["valid"] is True
    assert health["missing_small"] == []
    assert health["missing_256"] is False


def test_ico_health_flags_missing_small_sizes(fixtures, tmp_path):
    out = tmp_path / "partial.ico"
    icons.build_ico(fixtures["png"], out, sizes=[16, 256])
    health = icons.ico_health(out)
    assert health["valid"] is False
    assert health["sizes"] == [16, 256]
    assert health["missing_small"] == [32, 48]
    assert health["missing_256"] is False


def test_icon_build_pads_non_square_image(fixtures, tmp_path):
    from PIL import Image

    wide = tmp_path / "wide.png"
    Image.new("RGBA", (300, 100), (255, 0, 0, 255)).save(wide)
    out = tmp_path / "wide.ico"
    info = icons.build_ico(wide, out, sizes=[16, 32, 48, 256])
    assert info["sizes"] == [16, 32, 48, 256]
    assert icons.ico_health(out)["valid"] is True


def test_icon_cli_build_and_inspect(fixtures, tmp_path, run_json_cli):
    out = tmp_path / "cli.ico"
    code, data = run_json_cli(["icon", "build", "--from", str(fixtures["png"]), "--out", str(out)])
    assert code == 0 and data["ok"] is True
    assert data["sizes"] == list(icons.DEFAULT_SIZES)
    code, data = run_json_cli(["icon", "inspect", str(out)])
    assert code == 0 and data["ok"] is True and data["health"]["valid"] is True

    partial = tmp_path / "partial.ico"
    icons.build_ico(fixtures["png"], partial, sizes=[256])
    code, data = run_json_cli(["icon", "inspect", str(partial)])
    assert code == 3 and data["ok"] is False
    code, data = run_json_cli(["icon", "inspect", str(tmp_path / "missing.ico")])
    assert code == 3 and data["ok"] is False
