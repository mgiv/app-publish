"""OS path / registry environment with a fully isolated sandbox mode."""

from __future__ import annotations

import ctypes
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from .errors import AppPublishError


def _is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _known_folder(csidl: int, fallback: str) -> Path:
    if os.name == "nt":
        try:
            buf = ctypes.create_unicode_buffer(32768)
            res = ctypes.windll.shell32.SHGetFolderPathW(None, csidl, None, 0, buf)
            if res == 0 and buf.value:
                return Path(buf.value)
        except Exception:
            pass
    return Path(fallback)


@dataclass
class Env:
    target: str
    scope: str
    sandbox: Path | None
    local_appdata: Path
    appdata: Path
    program_files: Path
    program_data: Path
    user_profile: Path
    documents: Path
    desktop: Path
    start_menu: Path
    startup_folder: Path
    programs_root: Path
    state_root: Path
    registry_sandbox: str | None
    registry_hive: str
    is_admin: bool

    @property
    def lock_dir(self) -> Path:
        return self.state_root / "locks"

    @property
    def state_dir(self) -> Path:
        return self.state_root / "state"

    @property
    def uninstallers_dir(self) -> Path:
        return self.state_root / "uninstallers"

    @property
    def logs_dir(self) -> Path:
        return self.state_root / "logs"

    @property
    def staging_verify_dir(self) -> Path:
        return self.state_root / "verify-staging"

    def app_root(self, app_id: str) -> Path:
        return self.programs_root / app_id

    def uninstall_key(self, app_id: str) -> tuple[str, str]:
        if self.registry_sandbox:
            return "HKCU", self.registry_sandbox + "\\Uninstall\\" + app_id
        return self.registry_hive, "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + app_id

    def registry_key_for(self, hive: str, key: str) -> tuple[str, str]:
        if hive == "HKCU" and self.registry_sandbox:
            return "HKCU", self.registry_sandbox + "\\" + key
        return hive, key

    def environment_key(self) -> tuple[str, str]:
        if self.registry_sandbox:
            return "HKCU", self.registry_sandbox + "\\Environment"
        if self.registry_hive == "HKLM":
            return "HKLM", "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"
        return "HKCU", "Environment"

    def base_tokens(self, app_dir: Path | None = None) -> dict[str, str]:
        tokens = {
            "appdata": str(self.appdata),
            "localappdata": str(self.local_appdata),
            "documents": str(self.documents),
            "userprofile": str(self.user_profile),
            "programfiles": str(self.program_files),
            "state_dir": str(self.state_root),
        }
        if app_dir is not None:
            tokens["appdir"] = str(app_dir)
        return tokens

    def describe(self) -> dict:
        return {
            "target": self.target,
            "scope": self.scope,
            "sandbox": str(self.sandbox) if self.sandbox else None,
            "programs_root": str(self.programs_root),
            "state_root": str(self.state_root),
            "start_menu": str(self.start_menu),
            "registry_hive": self.registry_hive,
            "registry_sandbox": self.registry_sandbox,
            "is_admin": self.is_admin,
        }


def build_env(*, scope: str = "user", sandbox: str | os.PathLike | None = None, target: str = "windows") -> Env:
    admin = _is_admin()
    if target != "windows":
        raise AppPublishError(
            f"target {target!r} is not implemented in this version; Windows is the supported backend",
            code="target_unsupported",
            exit_code=2,
            hints=["See docs/RECIPES.md for the platform boundary and Linux/macOS notes."],
        )
    if sandbox:
        root = Path(sandbox).expanduser().resolve()
        local = root / "LocalAppData"
        appdata = root / "AppData"
        user = root / "User"
        prefix = "Software\\app-publish-sandbox\\s" + hashlib.sha256(str(root).lower().encode("utf-8")).hexdigest()[:10]
        start_menu = appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs"
        return Env(
            target=target,
            scope="user" if scope == "user" else scope,
            sandbox=root,
            local_appdata=local,
            appdata=appdata,
            program_files=root / "ProgramFiles",
            program_data=root / "ProgramData",
            user_profile=user,
            documents=user / "Documents",
            desktop=user / "Desktop",
            start_menu=start_menu,
            startup_folder=start_menu / "Startup",
            programs_root=local / "Programs",
            state_root=local / "app-publish",
            registry_sandbox=prefix,
            registry_hive="HKCU",
            is_admin=False,
        )

    local = Path(os.environ.get("LOCALAPPDATA") or _known_folder(0x1C, str(Path.home() / "AppData/Local")))
    appdata = Path(os.environ.get("APPDATA") or _known_folder(0x1A, str(Path.home() / "AppData/Roaming")))
    profile = Path(os.environ.get("USERPROFILE") or str(Path.home()))
    documents = _known_folder(0x05, str(profile / "Documents"))
    program_files = Path(os.environ.get("ProgramFiles") or _known_folder(0x26, "C:/Program Files"))
    program_data = Path(os.environ.get("ProgramData") or _known_folder(0x23, "C:/ProgramData"))
    if scope == "machine":
        start_menu = _known_folder(0x17, str(program_data / "Microsoft/Windows/Start Menu/Programs"))
        desktop = _known_folder(0x19, str(profile / "Public/Desktop"))
        programs_root = program_files
        state_root = program_data / "app-publish"
        hive = "HKLM"
    else:
        start_menu = _known_folder(0x02, str(appdata / "Microsoft/Windows/Start Menu/Programs"))
        desktop = _known_folder(0x10, str(profile / "Desktop"))
        programs_root = local / "Programs"
        state_root = local / "app-publish"
        hive = "HKCU"
    return Env(
        target=target,
        scope=scope,
        sandbox=None,
        local_appdata=local,
        appdata=appdata,
        program_files=program_files,
        program_data=program_data,
        user_profile=profile,
        documents=documents,
        desktop=desktop,
        start_menu=start_menu,
        startup_folder=start_menu / "Startup",
        programs_root=programs_root,
        state_root=state_root,
        registry_sandbox=None,
        registry_hive=hive,
        is_admin=admin,
    )
