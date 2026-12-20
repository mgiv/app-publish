"""Install-state persistence and ownership checks."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from .environment import Env
from .errors import AppPublishError
from .util import write_json_atomic

MARKER_NAME = ".app-publish.json"
SCHEMA = 1


def state_path(env: Env, app_id: str) -> Path:
    return env.state_dir / f"{app_id}.json"


def load_state(env: Env, app_id: str) -> dict | None:
    p = state_path(env, app_id)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        raise AppPublishError(
            f"install state is unreadable: {p} ({exc})",
            code="state_corrupt",
            details={"path": str(p)},
        ) from exc
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise AppPublishError(
            f"install state has an unsupported schema: {p}",
            code="state_corrupt",
            details={"path": str(p), "schema": data.get("schema") if isinstance(data, dict) else None},
        )
    return data


def save_state(env: Env, app_id: str, state: dict) -> Path:
    p = state_path(env, app_id)
    write_json_atomic(p, state)
    return p


def delete_state(env: Env, app_id: str) -> bool:
    p = state_path(env, app_id)
    try:
        p.unlink()
        return True
    except FileNotFoundError:
        return False


def write_marker(app_dir: Path, app_id: str, token: str, version: str) -> Path:
    marker = app_dir / MARKER_NAME
    write_json_atomic(marker, {"schema": SCHEMA, "owner": "app-publish", "id": app_id, "token": token, "version": version})
    return marker


def read_marker(directory: Path) -> dict | None:
    p = directory / MARKER_NAME
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict) or data.get("owner") != "app-publish":
        return None
    return data


def _restore_markers(markers: dict[Path, bytes]) -> None:
    for fp, raw in markers.items():
        if not raw:
            continue
        try:
            if not fp.exists():
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_bytes(raw)
        except OSError:
            pass


def remove_owned_tree(directory: Path) -> None:
    """Remove an install directory, deleting ownership markers only after files are gone.

    If any non-marker file cannot be removed (for example a locked executable), the
    markers stay untouched so the failed uninstall remains retryable and the directory
    stays recognisably owned. Markers are also restored if later pruning fails.
    """
    if not directory.exists():
        return
    markers: dict[Path, bytes] = {}
    for root, _dirs, files in os.walk(directory):
        for name in files:
            if name.lower() == MARKER_NAME:
                fp = Path(root) / name
                try:
                    markers[fp] = fp.read_bytes()
                except OSError:
                    markers[fp] = b""
    first_error: OSError | None = None
    for root, _dirs, files in os.walk(directory, topdown=False):
        for name in files:
            if name.lower() == MARKER_NAME:
                continue
            fp = Path(root) / name
            try:
                try:
                    os.remove(fp)
                except PermissionError:
                    try:
                        os.chmod(fp, stat.S_IWRITE)
                    except OSError:
                        pass
                    os.remove(fp)
            except FileNotFoundError:
                pass
            except OSError as exc:
                if first_error is None:
                    first_error = exc
    if first_error is not None:
        raise first_error
    for fp in list(markers):
        try:
            os.remove(fp)
        except FileNotFoundError:
            pass
        except OSError as exc:
            _restore_markers(markers)
            raise exc
    dirs_to_remove: list[Path] = []
    for root, _dirs, _files in os.walk(directory, topdown=False):
        rp = Path(root)
        if rp != directory:
            dirs_to_remove.append(rp)
    dirs_to_remove.append(directory)
    errors: list[OSError] = []
    for d in dirs_to_remove:
        try:
            os.rmdir(d)
        except FileNotFoundError:
            pass
        except OSError as exc:
            errors.append(exc)
    if errors:
        _restore_markers(markers)
        raise errors[0]


def directory_resembles_install(directory: Path, state: dict) -> bool:
    """True when an unmarked install directory contains only files recorded in state.

    Used to repair leftovers from a failed uninstall without ever deleting an
    unrelated directory that happens to sit at the same path.
    """
    try:
        if not directory.is_dir():
            return False
        allowed_top = {"app", "previous", ".staging"}
        for entry in directory.iterdir():
            if entry.is_symlink() or entry.name.lower() not in allowed_top:
                return False
        app_dir = directory / "app"
        prev_dir = directory / "previous"
        if not app_dir.is_dir() and not prev_dir.is_dir():
            return False
        for sub, st in (("app", state), ("previous", state.get("previous") or None)):
            d = directory / sub
            if not d.exists():
                continue
            if not d.is_dir():
                return False
            allowed = {MARKER_NAME.lower()}
            if isinstance(st, dict):
                for f in st.get("payload", {}).get("files", []):
                    if isinstance(f, dict) and f.get("path"):
                        allowed.add(str(f["path"]).replace("\\", "/").lower())
            for p in d.rglob("*"):
                if p.is_symlink():
                    return False
                if p.is_file():
                    rel = p.relative_to(d).as_posix().lower()
                    if rel not in allowed:
                        return False
                elif not p.is_dir():
                    return False
        return True
    except OSError:
        return False


def check_owned_dir(env: Env, app_id: str, directory: Path, *, allow_missing: bool = True) -> bool:
    """Refuse destructive operations on a directory that is not proven to be ours."""
    d = directory.resolve()
    expected_root = env.app_root(app_id).resolve()
    try:
        d.relative_to(expected_root)
    except ValueError:
        raise AppPublishError(
            f"refusing to touch a directory outside this app's install root: {d}",
            code="ownership_violation",
            details={"directory": str(d), "expected_root": str(expected_root)},
        )
    if not d.exists():
        if allow_missing:
            return False
        raise AppPublishError(f"directory does not exist: {d}", code="not_found")
    marker = read_marker(d)
    if not marker or marker.get("id") != app_id:
        raise AppPublishError(
            f"directory is not marked as owned by app-publish: {d}",
            code="ownership_violation",
            details={"directory": str(d), "marker_found": bool(marker)},
            hints=["Refusing to delete or replace a directory without our .app-publish.json ownership marker."],
        )
    return True
