"""Shared utility functions for StealthOps."""

from __future__ import annotations

import re


def refang(indicator: str) -> str:
    """Strip common defanging characters from an indicator string.

    Handles: [.] (.) [dot] (dot) [:] hxxp:// hxxps://
    """
    s = indicator.strip()
    # Protocol defanging — must run before dot replacement
    s = re.sub(r"^hxxps://", "https://", s, flags=re.IGNORECASE)
    s = re.sub(r"^hxxp://", "http://", s, flags=re.IGNORECASE)
    # Colon defanging
    s = s.replace("[:]", ":")
    # Dot defanging
    s = s.replace("[.]", ".")
    s = s.replace("(.)", ".")
    s = re.sub(r"\[dot\]", ".", s, flags=re.IGNORECASE)
    s = re.sub(r"\(dot\)", ".", s, flags=re.IGNORECASE)
    return s


# ---------------------------------------------------------------------------
# Secret redaction
# ---------------------------------------------------------------------------
# Several providers send their API key as a URL parameter (?key=, ?apikey=,
# ?token=).  requests puts the full URL in connection-error messages, so
# without redaction a key could reach CLI output, a PDF, the cache or an MCP
# client.  Exact-value replacement runs on everything; the URL-parameter
# pattern only runs on error text, because observed IOC URLs legitimately
# carry token=/key= parameters and must not be altered.

REDACTED = "[REDACTED]"
_MIN_SECRET_LEN = 6
_SECRET_ENV_SUFFIXES = ("_API_KEY", "_API_SECRET", "_API_ID", "_TOKEN", "_SECRET", "_PASS", "_PASSWORD")
_SECRET_ENV_NAMES = ("FERNET_KEY", "CTFD_SECRET_KEY")
_SECRET_PARAM_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(key|apikey|api_key|api-key|token|access_token|auth|secret|password)=([^&\s'\"<>),;]+)"
)


def secret_values_from_env(environ: dict[str, str] | None = None) -> set[str]:
    """Every configured secret-looking environment value (comma lists split)."""
    import os

    env = os.environ if environ is None else environ
    found: set[str] = set()
    for name, raw in env.items():
        upper = name.upper()
        if upper in _SECRET_ENV_NAMES or upper.endswith(_SECRET_ENV_SUFFIXES):
            for part in str(raw or "").split(","):
                part = part.strip()
                if len(part) >= _MIN_SECRET_LEN:
                    found.add(part)
    return found


def expand_secret(value: str) -> set[str]:
    """A stored key plus its parts (e.g. Censys 'pat:<k>' / 'basic:<id>:<secret>')."""
    out: set[str] = set()
    text = str(value or "").strip()
    if len(text) >= _MIN_SECRET_LEN:
        out.add(text)
    for part in text.split(":"):
        part = part.strip()
        if len(part) >= _MIN_SECRET_LEN and part not in ("pat", "basic"):
            out.add(part)
    return out


def redact(text: str, secrets: set[str] | frozenset[str] | tuple[str, ...] = (), *, params: bool = True) -> str:
    """Replace known secret values (and, if *params*, secret-looking URL params)."""
    if not isinstance(text, str) or not text:
        return text
    for secret in sorted(secrets, key=len, reverse=True):
        if secret and len(secret) >= _MIN_SECRET_LEN and secret in text:
            text = text.replace(secret, REDACTED)
    if params:
        text = _SECRET_PARAM_RE.sub(lambda m: f"{m.group(1)}={REDACTED}", text)
    return text


def redact_obj(obj, secrets, _errorish: bool = False):
    """Recursively redact a JSON-like structure (returns a new object).

    Known secret values are replaced everywhere; URL-parameter masking applies
    only beneath keys that look like error fields.
    """
    if isinstance(obj, str):
        return redact(obj, secrets, params=_errorish)
    if isinstance(obj, dict):
        return {
            k: redact_obj(v, secrets, _errorish or ("error" in str(k).lower()))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_obj(v, secrets, _errorish) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(v, secrets, _errorish) for v in obj)
    return obj
