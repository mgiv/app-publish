"""Small shared helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

TOKEN_RE = re.compile(r"\{([a-z_][a-z0-9_]*)\}")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def today_stamp() -> str:
    return datetime.now().strftime("%Y%m%d")


def sha256_file(path: os.PathLike | str, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def format_bytes(n: int | float) -> str:
    value = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def normalize_rel(path: str) -> str:
    """Normalise a manifest/app-relative path to posix form and reject escapes."""
    from .errors import ManifestError

    if not isinstance(path, str) or not path.strip():
        raise ManifestError("empty relative path")
    p = path.replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    if p.startswith("/") or re.match(r"^[A-Za-z]:", p) or p.startswith("//"):
        raise ManifestError(f"path must be relative, got: {path!r}")
    parts = []
    for part in p.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise ManifestError(f"path must not contain '..': {path!r}")
        parts.append(part)
    if not parts:
        raise ManifestError(f"path resolves to nothing: {path!r}")
    return "/".join(parts)


def safe_join(root: Path, rel: str) -> Path:
    from .errors import ManifestError

    rel_norm = normalize_rel(rel)
    root_resolved = root.resolve()
    candidate = (root_resolved / Path(*rel_norm.split("/"))).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError:
        raise ManifestError(f"path escapes its root: {rel!r}")
    return candidate


def norm_win_path(path: os.PathLike | str) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(str(path))))


def same_win_path(a: os.PathLike | str, b: os.PathLike | str) -> bool:
    return norm_win_path(a) == norm_win_path(b)


def numeric_version(value: str | None) -> list[int]:
    if not value:
        return []
    m = re.match(r"\s*(\d+(?:\.\d+)*)", str(value))
    if not m:
        return []
    return [int(x) for x in m.group(1).split(".")]


def versions_match(declared: str | None, actual: str | None) -> bool:
    """Compare declared version with a PE version string, tolerating trailing .0 parts."""
    d = numeric_version(declared)
    a = numeric_version(actual)
    if not d or not a:
        return False
    n = min(len(d), len(a))
    # Pad the shorter with zeros to at least 4 components.
    width = max(len(d), len(a), 4)
    dd = d + [0] * (width - len(d))
    aa = a + [0] * (width - len(a))
    return dd[:width] == aa[:width] and d[:n] == a[:n]


def expand_tokens(value: str, tokens: dict[str, str]) -> str:
    def repl(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in tokens:
            raise KeyError(key)
        return tokens[key]

    return TOKEN_RE.sub(repl, value)


def b64_json(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def which(name: str) -> str | None:
    return shutil.which(name)


def run_capture(cmd: Iterable[str], *, cwd: str | os.PathLike | None = None, timeout: float | None = None, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
    )


def tail(text: str | None, limit: int = 2000) -> str:
    if not text:
        return ""
    text = text.strip()
    if len(text) <= limit:
        return text
    return "..." + text[-limit:]


def write_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


_RESERVED_WIN = {
    "CON", "PRN", "AUX", "NUL",
    *{f"COM{i}" for i in range(1, 10)},
    *{f"LPT{i}" for i in range(1, 10)},
}


def normalize_rel_dest(path: str, *, allow_dir_marker: bool = True) -> str:
    """Validate a destination path inside the installed app directory."""
    from .errors import ManifestError

    if not isinstance(path, str) or not path.strip():
        raise ManifestError("empty destination path")
    p = path.replace("\\", "/").strip()
    if p in (".", "./"):
        if allow_dir_marker:
            return "."
        raise ManifestError("destination must include a filename")
    trailing = p.endswith("/")
    if trailing and not allow_dir_marker:
        raise ManifestError(f"destination must be a file path, not a directory: {path!r}")
    p = p.rstrip("/")
    try:
        norm = normalize_rel(p)
    except ManifestError as exc:
        raise ManifestError(f"invalid destination path {path!r}: {exc.message}")
    for part in norm.split("/"):
        if any(ch in '<>:"|?*' for ch in part) or part.endswith((" ", ".")):
            raise ManifestError(f"invalid Windows destination component in {path!r}")
        stem = part.split(".")[0].upper()
        if stem in _RESERVED_WIN:
            raise ManifestError(f"reserved Windows device name in destination: {path!r}")
    return norm
