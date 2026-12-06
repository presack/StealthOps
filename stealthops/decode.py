"""Safe static decoder for inline payloads (zero project imports, never executes anything).

Phishing kits and panels hide their real destinations in inline JavaScript:
`atob("aHR0cHM6Ly9...")`, `String.fromCharCode(104,116,...)`, hex/unicode
escape runs, or byte arrays XORed with a small key.  This module recognises
those shapes with regular expressions and decodes them the way the browser
would, without running any code.  Results are leads: they say what a literal
decodes to, not that the page uses it.

decode_payloads(text) -> [{"method", "offset", "length", "decoded", "truncated"}]

Methods: base64 (atob / Buffer.from(..., "base64") arguments, and long
base64 literals), fromcharcode, escapes (\\xNN / \\uNNNN runs), xor_array
(an integer array with a `^ key` nearby), xor_bruteforce (a decoded base64
blob that is binary until XORed with a single byte key into text with URL
or HTML markers).  Decoded text is scanned again once (nested encodings).
"""

from __future__ import annotations

import base64
import binascii
import re

MAX_INPUT = 2_000_000          # characters scanned per text
MAX_RESULTS = 50
MAX_DECODED_CHARS = 4000       # returned per payload (the full decode is scanned for indicators)
MIN_PRINTABLE = 0.85

_ATOB_RE = re.compile(r"""(?:\batob|Buffer\.from|base64_decode|b64decode)\s*\(\s*(['"`])([A-Za-z0-9+/=_\-\s\\]{12,})\1""")
_B64_LITERAL_RE = re.compile(r"""(['"`])([A-Za-z0-9+/]{80,}={0,2})\1""")
_FROMCHARCODE_RE = re.compile(r"String\.fromCharCode\s*\(\s*((?:0x[0-9a-fA-F]+|\d{1,6})(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d{1,6})){3,})\s*\)")
_ESCAPES_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]{1,6}\}){8,}")
_INT_ARRAY_RE = re.compile(r"\[\s*((?:0x[0-9a-fA-F]+|\d{1,3})(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d{1,3})){7,})\s*\]")
_XOR_KEY_RE = re.compile(r"\^\s*(0x[0-9a-fA-F]{1,2}|\d{1,3})\b")
# var k = atob("..."), d = atob("...");  ...  d.charCodeAt(i) ^ k.charCodeAt(i % k.length)
_ATOB_VAR_RE = re.compile(r"""\b([A-Za-z_$][\w$]*)\s*=\s*(?:window\.)?atob\s*\(\s*(['"`])([A-Za-z0-9+/=_\-]{1,})\2\s*\)""")
_CHARCODE_XOR_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\.charCodeAt\s*\([^)]*\)\s*\^\s*([A-Za-z_$][\w$]*)\.charCodeAt\s*\(")
_TEXT_MARKERS = re.compile(r"(?i)https?://|www\.|<(?:html|script|form|iframe|div|a\s)|\.(?:com|net|org|php|js)\b|function|document\.|window\.")


def _int(token: str) -> int:
    return int(token, 16) if token.lower().startswith("0x") else int(token)


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    ok = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return ok / len(text)


def _as_text(raw: bytes) -> str | None:
    for codec in ("utf-8", "latin-1"):
        try:
            text = raw.decode(codec)
        except UnicodeDecodeError:
            continue
        if _printable_ratio(text) >= MIN_PRINTABLE:
            return text
    return None


def _b64(value: str) -> bytes | None:
    value = re.sub(r"\s|\\n|\\r", "", value)
    if len(value) < 12:
        return None
    alt = "-_" if ("-" in value or "_" in value) else None
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.b64decode(padded, altchars=alt.encode() if alt else None, validate=True)
    except (binascii.Error, ValueError):
        return None


def _xor_brute(raw: bytes) -> tuple[int, str] | None:
    """Single-byte XOR key turning `raw` into text with URL/HTML/JS markers."""
    for key in range(1, 256):
        text = _as_text(bytes(b ^ key for b in raw))
        if text and _TEXT_MARKERS.search(text):
            return key, text
    return None


def _escapes(run: str) -> str | None:
    def repl(m: re.Match[str]) -> str:
        tok = m.group(0)
        if tok.startswith("\\x"):
            return chr(int(tok[2:], 16))
        if tok.startswith("\\u{"):
            return chr(int(tok[3:-1], 16))
        return chr(int(tok[2:], 16))
    try:
        return re.sub(r"\\x[0-9a-fA-F]{2}|\\u\{[0-9a-fA-F]{1,6}\}|\\u[0-9a-fA-F]{4}", repl, run)
    except (ValueError, OverflowError):
        return None


def _b64_any(value: str) -> bytes | None:
    """Like _b64 but for short values too (XOR keys are often a few characters)."""
    padded = value + "=" * (-len(value) % 4)
    alt = b"-_" if ("-" in value or "_" in value) else None
    try:
        return base64.b64decode(padded, altchars=alt, validate=True)
    except (binascii.Error, ValueError):
        return None


def _xor_key_vars(text: str) -> list[tuple[re.Match[str], str, str]]:
    """Repeating-key XOR of two atob()-decoded variables: (data assignment match, decoded, key preview)."""
    assigned: dict[str, re.Match[str]] = {}
    for m in _ATOB_VAR_RE.finditer(text):
        assigned.setdefault(m.group(1), m)
    found: list[tuple[re.Match[str], str, str]] = []
    done: set[str] = set()
    for x in _CHARCODE_XOR_RE.finditer(text):
        a, b = x.group(1), x.group(2)
        if a not in assigned or b not in assigned or a == b:
            continue
        ra, rb = _b64_any(assigned[a].group(3)), _b64_any(assigned[b].group(3))
        if not ra or not rb:
            continue
        data_name, data, key = (a, ra, rb) if len(ra) >= len(rb) else (b, rb, ra)  # key is the shorter one
        if data_name in done:
            continue
        decoded = _as_text(bytes(v ^ key[i % len(key)] for i, v in enumerate(data)))
        if decoded:
            done.add(data_name)
            found.append((assigned[data_name], decoded, _as_text(key) or key.hex()))
    return found


def _candidates(text: str) -> list[tuple[str, int, int, str, dict]]:
    """(method, offset, length, decoded, extra) for one pass over `text`."""
    out: list[tuple[str, int, int, str, dict]] = []
    spans: list[tuple[int, int]] = []

    def add(method: str, m: re.Match[str], decoded: str | None, **extra: object) -> None:
        if not decoded or len(decoded.strip()) < 4 or _printable_ratio(decoded) < MIN_PRINTABLE:
            return
        if any(a <= m.start() < b for a, b in spans):  # inside a payload already decoded
            return
        spans.append((m.start(), m.end()))
        out.append((method, m.start(), m.end() - m.start(), decoded, dict(extra)))

    for m, decoded, key in _xor_key_vars(text):  # before plain base64: the data alone is noise
        add("xor_key_var", m, decoded, key=key[:64], json=decoded.lstrip()[:1] in "{[")
    for pattern in (_ATOB_RE, _B64_LITERAL_RE):
        for m in pattern.finditer(text):
            raw = _b64(m.group(2))
            if raw is None:
                continue
            decoded = _as_text(raw)
            if decoded is not None and (_TEXT_MARKERS.search(decoded) or " " in decoded.strip()):
                add("base64", m, decoded)
                continue
            hit = _xor_brute(raw) if len(raw) >= 8 else None
            if hit:
                add("xor_bruteforce", m, hit[1], key=hit[0])
            elif decoded is not None:
                add("base64", m, decoded)
    for m in _FROMCHARCODE_RE.finditer(text):
        try:
            add("fromcharcode", m, "".join(chr(_int(t)) for t in re.split(r"\s*,\s*", m.group(1).strip())))
        except (ValueError, OverflowError):
            continue
    for m in _ESCAPES_RE.finditer(text):
        add("escapes", m, _escapes(m.group(0)))
    for m in _INT_ARRAY_RE.finditer(text):
        values = [_int(t) for t in re.split(r"\s*,\s*", m.group(1).strip())]
        if any(v > 255 for v in values):
            continue
        window = text[max(0, m.start() - 300):m.end() + 300]
        key_m = _XOR_KEY_RE.search(window)
        if key_m:
            key = _int(key_m.group(1)) & 0xFF
            add("xor_array", m, _as_text(bytes(v ^ key for v in values)), key=key)
        else:
            add("char_array", m, _as_text(bytes(values)))
    return out


def decode_payloads(text: str) -> list[dict[str, object]]:
    """Decoded inline payloads in `text`, nested encodings followed one level deeper."""
    body = str(text or "")[:MAX_INPUT]
    results: list[dict[str, object]] = []
    for method, offset, length, decoded, extra in _candidates(body):
        item: dict[str, object] = {"method": method, "offset": offset, "length": length,
                                   "decoded": decoded[:MAX_DECODED_CHARS],
                                   "truncated": len(decoded) > MAX_DECODED_CHARS, "_full": decoded, **extra}
        results.append(item)
        for inner_method, _, _, inner, inner_extra in _candidates(decoded):
            results.append({"method": f"{method}>{inner_method}", "offset": offset, "length": length,
                            "decoded": inner[:MAX_DECODED_CHARS], "truncated": len(inner) > MAX_DECODED_CHARS,
                            "_full": inner, **inner_extra})
        if len(results) >= MAX_RESULTS:
            break
    return results[:MAX_RESULTS]


def public_view(results: list[dict[str, object]]) -> list[dict[str, object]]:
    """Results without the internal full decode."""
    return [{k: v for k, v in r.items() if k != "_full"} for r in results]
