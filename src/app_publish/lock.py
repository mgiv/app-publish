"""Per-app cross-process lock under the state directory."""

from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path
from typing import Any

from .environment import Env
from .errors import AppPublishError, EXIT_LOCKED
from .processes import is_alive
from .util import now_iso


class AppLock:
    def __init__(self, env: Env, app_id: str, command: str) -> None:
        self.env = env
        self.app_id = app_id
        self.command = command
        self.path = env.lock_dir / f"{app_id}.lock"
        self.token = uuid.uuid4().hex
        self.acquired = False

    def _holder(self) -> dict | None:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def _stale(self, holder: dict | None) -> bool:
        if not holder:
            return True
        try:
            created = float(holder.get("created_unix", 0))
        except Exception:
            created = 0
        if created and time.time() - created > 3600:
            return True
        pid = int(holder.get("pid", 0) or 0)
        return not is_alive(pid) if pid else True

    def acquire(self) -> "AppLock":
        self.env.lock_dir.mkdir(parents=True, exist_ok=True)
        for attempt in range(2):
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump({"pid": os.getpid(), "command": self.command, "token": self.token, "created_at": now_iso(), "created_unix": time.time()}, fh)
                self.acquired = True
                return self
            except FileExistsError:
                holder = self._holder()
                if attempt == 0 and self._stale(holder):
                    try:
                        self.path.unlink()
                    except OSError:
                        pass
                    continue
                raise AppPublishError(
                    f"another app-publish run holds the lock for {self.app_id}",
                    code="locked",
                    exit_code=EXIT_LOCKED,
                    details={"lock_path": str(self.path), "holder": holder},
                    hints=["Wait for the other run to finish or remove a stale lock file."],
                )
        raise AppPublishError(f"could not acquire lock: {self.path}", code="locked", exit_code=EXIT_LOCKED)

    def release(self) -> None:
        if not self.acquired:
            return
        try:
            holder = self._holder()
            if holder and holder.get("token") == self.token:
                self.path.unlink()
        except OSError:
            pass
        self.acquired = False

    def __enter__(self) -> "AppLock":
        return self.acquire()

    def __exit__(self, *exc: Any) -> None:
        self.release()


def lock_holder(env: Env, app_id: str) -> dict | None:
    p = env.lock_dir / f"{app_id}.lock"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    pid = int(data.get("pid", 0) or 0)
    data["alive"] = bool(pid and is_alive(pid))
    data["lock_path"] = str(p)
    return data
