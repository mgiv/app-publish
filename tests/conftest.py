"""Shared fixtures: compile tiny demo apps with the built-in Framework csc.exe."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from app_publish import cli, icons, processes, win_registry  # noqa: E402

CSC = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")

GUI_CS = r'''
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyTitle("DemoGui")]
[assembly: System.Reflection.AssemblyProduct("DemoGui")]
[assembly: System.Reflection.AssemblyDescription("GUI fixture for app-publish tests")]
[assembly: System.Reflection.AssemblyVersion("1.2.3.4")]
[assembly: System.Reflection.AssemblyFileVersion("1.2.3.4")]

static class Program {
    [STAThread]
    static int Main(string[] args) {
        string dir = Path.GetDirectoryName(Application.ExecutablePath).ToLowerInvariant();
        string ev;
        using (SHA1 sha = SHA1.Create()) {
            byte[] h = sha.ComputeHash(Encoding.UTF8.GetBytes(dir));
            ev = "AppPublishDemoQuit_" + BitConverter.ToString(h).Replace("-", "");
        }
        if (Array.IndexOf(args, "--quit") >= 0) {
            try { using (EventWaitHandle w = EventWaitHandle.OpenExisting(ev)) { w.Set(); } } catch { }
            return 0;
        }
        EventWaitHandle quit = new EventWaitHandle(false, EventResetMode.AutoReset, ev);
        Application.EnableVisualStyles();
        Form f = new Form();
        f.Text = "AppPublish Demo";
        f.Width = 360; f.Height = 200;
        f.Shown += delegate {
            ThreadPool.QueueUserWorkItem(delegate {
                if (quit.WaitOne(90000)) {
                    try { f.BeginInvoke(new Action(delegate { f.Close(); })); } catch { }
                }
            });
        };
        Application.Run(f);
        quit.Close();
        return 0;
    }
}
'''

CLI_CS = r'''
using System;

[assembly: System.Reflection.AssemblyTitle("DemoCli")]
[assembly: System.Reflection.AssemblyProduct("DemoCli")]
[assembly: System.Reflection.AssemblyDescription("CLI fixture for app-publish tests")]
[assembly: System.Reflection.AssemblyVersion("1.2.3.4")]
[assembly: System.Reflection.AssemblyFileVersion("1.2.3.4")]

static class Program {
    static int Main(string[] args) {
        if (Array.IndexOf(args, "--version") >= 0) {
            Console.WriteLine("DemoCli 1.2.3.4");
            return 0;
        }
        Console.WriteLine("usage: DemoCli --version");
        return 2;
    }
}
'''


def _compile(cs: str, exe: Path, ico: Path | None, *, gui: bool) -> Path:
    src = exe.with_suffix(".cs")
    src.write_text(cs, encoding="ascii")
    cmd = [str(CSC), "/nologo", "/platform:x64", "/target:" + ("winexe" if gui else "exe"), f"/out:{exe}"]
    if ico is not None:
        cmd.append(f"/win32icon:{ico}")
    if gui:
        cmd += ["/r:System.Windows.Forms.dll", "/r:System.Drawing.dll"]
    cmd.append(str(src))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if proc.returncode != 0 or not exe.is_file():
        raise RuntimeError(f"csc failed for {exe.name}: {proc.stdout}\n{proc.stderr}")
    return exe


@pytest.fixture(scope="session")
def fixtures(tmp_path_factory):
    if not CSC.is_file():
        pytest.skip("Framework csc.exe not available")
    d = tmp_path_factory.mktemp("app_publish_fixtures")
    try:
        from PIL import Image
    except Exception:
        pytest.skip("Pillow is required to generate the fixture .ico")
    master = d / "master.png"
    Image.new("RGBA", (256, 256), (40, 120, 200, 255)).save(master)
    ico = d / "demo.ico"
    icons.build_ico(master, ico)
    gui = _compile(GUI_CS, d / "DemoGui.exe", ico, gui=True)
    cli_exe = _compile(CLI_CS, d / "DemoCli.exe", ico, gui=False)
    return {"dir": d, "ico": ico, "gui": gui, "cli": cli_exe, "png": master}


class Runner:
    def __init__(self) -> None:
        self.calls = 0

    def make(
        self,
        tmp_path: Path,
        fixtures: dict,
        *,
        app_id: str = "test.DemoGui",
        name: str = "DemoGui",
        version: str | None = "1.2.3.4",
        kind: str = "gui",
        launch: str = "DemoGui.exe",
        exe: str = "gui",
        description: str = "Demo GUI app",
        quit_args: list[str] | None = None,
        quit_inline: bool = False,
        start_menu: bool | None = None,
        add_to_path: bool = False,
        shortcut_icon: str | None = "icon.ico",
        console: str | None = None,
        arch: str | None = "x64",
        data: str = "one",
        include_ico: bool = True,
        include_exe: bool = True,
        extra_app: str = "",
        extra_windows: str = "",
        extra_payload: str = "",
        extra_top: str = "",
        verify_toml: str = "",
        icon_field: str | None = "assets/icon.ico",
        payload_from: str | None = None,
        extra_files: dict[str, str] | None = None,
    ) -> dict:
        self.calls += 1
        n = self.calls
        root = tmp_path / f"app{n}"
        root.mkdir(parents=True, exist_ok=True)
        (root / "assets").mkdir(exist_ok=True)
        shutil.copy2(fixtures["ico"], root / "assets" / "icon.ico")
        if include_exe:
            src = fixtures["cli"] if exe == "cli" else fixtures["gui"]
            shutil.copy2(src, root / launch)
        if include_ico:
            shutil.copy2(fixtures["ico"], root / "icon.ico")
        (root / "version.txt").write_text(data, encoding="utf-8")
        for rel, text in (extra_files or {}).items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")

        lines: list[str] = ["schema = 1", "", "[app]"]
        lines.append(f'id = "{app_id}"')
        lines.append(f'name = "{name}"')
        if version is not None:
            lines.append(f'version = "{version}"')
        lines.append('publisher = "Test Publisher"')
        lines.append(f'description = "{description}"')
        lines.append('license = "MIT"')
        lines.append(f'kind = "{kind}"')
        lines.append(f'launch = "{launch}"')
        if icon_field is not None:
            lines.append(f'icon = "{icon_field}"')
        if quit_args is not None:
            if quit_inline:
                arr = ", ".join(f'"{a}"' for a in quit_args)
                lines.append(f"quit = [{arr}]")
            else:
                arr = ", ".join(f'"{a}"' for a in quit_args)
                lines.append(f"quit = {{ args = [{arr}], timeout_secs = 5 }}")
        if extra_app.strip():
            lines.append(extra_app)
        lines += ["", "[source]", 'root = "."']
        lines += ["", "[[payload]]"]
        lines.append(f'from = "{payload_from or launch}"')
        lines.append(f'to = "{launch}"')
        if include_ico:
            lines += ["", "[[payload]]", 'from = "icon.ico"', 'to = "icon.ico"']
        lines += ["", "[[payload]]", 'from = "version.txt"', 'to = "version.txt"']
        if extra_payload.strip():
            lines.append(extra_payload)
        lines += ["", "[windows]", 'scope = "user"']
        if start_menu is not None:
            lines.append(f"start_menu = {'true' if start_menu else 'false'}")
        if start_menu:
            lines.append(f'start_menu_name = "{name}"')
        if shortcut_icon is not None:
            lines.append(f'shortcut_icon = "{shortcut_icon}"')
        if add_to_path:
            lines.append("add_to_path = true")
        if console is not None:
            lines.append(f'console = "{console}"')
        if arch is not None:
            lines.append(f'arch = "{arch}"')
        if extra_windows.strip():
            lines.append(extra_windows)
        if verify_toml.strip():
            lines += ["", "[verify]", verify_toml]
        if extra_top.strip():
            lines += ["", extra_top]
        manifest = root / "publish.toml"
        manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        sandbox = tmp_path / f"sandbox{n}"
        return {"root": root, "manifest": manifest, "sandbox": sandbox, "id": app_id, "name": name}


@pytest.fixture
def make_app(tmp_path, fixtures):
    runner = Runner()
    sandboxes: list[Path] = []

    def _make(**kwargs) -> dict:
        info = runner.make(tmp_path, fixtures, **kwargs)
        sandboxes.append(info["sandbox"])
        return info

    yield _make
    for sb in sandboxes:
        root = sb.expanduser().resolve()
        prefix = "Software\\app-publish-sandbox\\s" + hashlib.sha256(str(root).lower().encode("utf-8")).hexdigest()[:10]
        try:
            win_registry.delete_tree("HKCU", prefix)
        except Exception:
            pass


def run_cli(args: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out, err
    try:
        code = cli.main(list(args))
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return code, out.getvalue(), err.getvalue()


def run_json(args: list[str]) -> tuple[int, dict]:
    argv = list(args)
    if "--json" not in argv:
        argv.append("--json")
    code, out, err = run_cli(argv)
    try:
        data = json.loads(out)
    except Exception as exc:
        raise AssertionError(f"CLI did not emit JSON (exit {code}).\nSTDOUT:\n{out}\nSTDERR:\n{err}") from exc
    return code, data


@pytest.fixture
def run():
    return run_cli


@pytest.fixture
def run_json_cli():
    return run_json


@pytest.fixture
def start_gui():
    procs: list[subprocess.Popen] = []

    def _start(exe: Path, cwd: Path | None = None, *, wait_window: bool = True) -> subprocess.Popen:
        proc = subprocess.Popen([str(exe)], cwd=str(cwd or exe.parent), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(proc)
        if wait_window:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f"GUI fixture exited early with {proc.returncode}")
                if processes.windows_for_pid(proc.pid):
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("GUI fixture window did not appear")
        return proc

    yield _start
    for proc in procs:
        if proc.poll() is None:
            try:
                processes.terminate(proc.pid)
            except Exception:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
