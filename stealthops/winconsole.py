"""Windows console line input with Ctrl-L = clear screen (zero project imports).

Python's input() on Windows reads through ReadConsoleW, which only returns on Enter, so Ctrl-L
shows up as ^L in the line.  ReadConsoleW also takes a CONSOLE_READCONSOLE_CONTROL whose
dwCtrlWakeupMask makes it return as soon as one of the named control characters is typed (cmd.exe
uses this for Tab completion).  read_line() asks to wake on Ctrl-L, clears the screen, prints the
prompt again and hands the typed text back to the console as already-entered characters
(nInitialChars), so editing, the Up-arrow history and F7 keep working as with input().
"""

from __future__ import annotations

import os
import sys
import time
from typing import Callable

CTRL_L = "\x0c"
CTRL_Z = "\x1a"
BUFFER_CHARS = 8192


def clear_screen() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def _console_reader() -> Callable[[str], str | None] | None:
    """A function(initial_text) -> raw text read (None on Ctrl-C), or None when stdin is not a
    Windows console (redirected input, other platforms)."""
    if sys.platform != "win32":
        return None
    try:
        if not sys.stdin.isatty():
            return None
        import ctypes
        from ctypes import wintypes
    except Exception:
        return None
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = kernel32.GetStdHandle(-10)  # STD_INPUT_HANDLE
    mode = wintypes.DWORD()
    if not handle or not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
        return None

    class ReadControl(ctypes.Structure):
        _fields_ = [("nLength", wintypes.ULONG), ("nInitialChars", wintypes.ULONG),
                    ("dwCtrlWakeupMask", wintypes.ULONG), ("dwControlKeyState", wintypes.ULONG)]

    def read(initial: str) -> str | None:
        buf = ctypes.create_unicode_buffer(BUFFER_CHARS)
        buf.value = initial
        control = ReadControl(ctypes.sizeof(ReadControl), len(initial), 1 << ord(CTRL_L), 0)
        count = wintypes.DWORD()
        ok = kernel32.ReadConsoleW(handle, buf, BUFFER_CHARS - 1, ctypes.byref(count), ctypes.byref(control))
        if not ok or count.value == 0:
            return None  # Ctrl-C (ERROR_OPERATION_ABORTED) or a closed console
        return buf[:count.value]
    return read


def read_line(prompt: str, reader: Callable[[str], str | None] | None = None,
              clear: Callable[[], None] = clear_screen, out=None) -> str:  # noqa: ANN001
    """input(prompt) with Ctrl-L clearing the screen.  Falls back to input() when stdin is not
    a console.  Raises EOFError on Ctrl-Z + Enter and KeyboardInterrupt on Ctrl-C, like input()."""
    reader = reader or _console_reader()
    if reader is None:
        return input(prompt)
    out = out or sys.stdout
    text = ""
    while True:
        out.write(prompt + text)
        out.flush()
        raw = reader(text)
        if raw is None:
            time.sleep(0.05)  # let Python's SIGINT handler run first; it raises the same thing
            raise KeyboardInterrupt
        if CTRL_L in raw:
            text = raw.replace(CTRL_L, "").replace("\r", "").replace("\n", "")
            clear()
            continue
        line = raw.rstrip("\r\n")
        if line.startswith(CTRL_Z):
            raise EOFError
        return line
