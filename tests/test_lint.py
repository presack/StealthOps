"""Static check: no undefined names anywhere in the package (pyflakes, real errors only).

Moving code between modules (the 2026-12-13 refactor) is where a missing import slips through;
a test only catches it if it happens to run that line.  Style findings (unused imports, unused
variables, f-strings without placeholders) are ignored on purpose.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pyflakes_api = pytest.importorskip("pyflakes.api")
from pyflakes import messages  # noqa: E402

PACKAGE = Path(__file__).resolve().parents[1] / "stealthops"
ERRORS = (
    messages.UndefinedName,
    messages.UndefinedLocal,
    messages.UndefinedExport,
    messages.ImportStarUsed,          # hides undefined names in that module
    messages.DuplicateArgument,
    messages.ReturnOutsideFunction,
)


class _Collect:
    def __init__(self) -> None:
        self.found: list[str] = []

    def unexpectedError(self, filename, msg) -> None:  # noqa: ANN001, N802
        self.found.append(f"{filename}: {msg}")

    def syntaxError(self, filename, msg, lineno, offset, text) -> None:  # noqa: ANN001, N802
        self.found.append(f"{filename}:{lineno}: syntax error: {msg}")

    def flake(self, message) -> None:  # noqa: ANN001
        if isinstance(message, ERRORS):
            self.found.append(str(message))


def test_no_undefined_names() -> None:
    reporter = _Collect()
    files = sorted(PACKAGE.rglob("*.py"))
    assert len(files) > 40
    for path in files:
        pyflakes_api.checkPath(str(path), reporter)
    assert reporter.found == []
