"""Error types and stable exit codes for app-publish."""

from __future__ import annotations

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_VERIFY = 3
EXIT_ELEVATION = 4
EXIT_LOCKED = 5
EXIT_RUNNING = 6


class AppPublishError(Exception):
    """Structured error surfaced as JSON/human output and mapped to an exit code."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "error",
        exit_code: int = EXIT_ERROR,
        details: dict | None = None,
        hints: list[str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.exit_code = exit_code
        self.details = details or {}
        self.hints = hints or []

    def to_dict(self) -> dict:
        out = {"code": self.code, "message": self.message}
        if self.details:
            out["details"] = self.details
        if self.hints:
            out["hints"] = self.hints
        return out


class ManifestError(AppPublishError):
    def __init__(self, message: str, *, code: str = "manifest_invalid", details: dict | None = None, hints: list[str] | None = None) -> None:
        super().__init__(message, code=code, exit_code=EXIT_USAGE, details=details, hints=hints)
