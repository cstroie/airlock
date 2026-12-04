from __future__ import annotations


class RuleViolation(Exception):
    """A business rule refused the action. ``code`` is a message key shown to staff."""

    def __init__(self, code: str, field: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.field = field
