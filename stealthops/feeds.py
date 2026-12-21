"""Downloaded reference lists (Tor exits and relays, abuse.ch SSLBL and Feodo, Spamhaus DROP),
kept on disk so every process starts with a copy, refreshed in the background.

Zero project imports (keystore lazily for the folder).  Providers register their lists at import
(`register`) and read them with `get(name)`:
- fresh copy in memory or on disk -> returned at once;
- stale copy -> returned at once, a background refresh starts;
- no copy yet -> waits for a download already running (the launch warm-up) or downloads now;
  only one download per list at a time.
`warm_up()` (console, web dashboard, MCP server at start) loads and refreshes every registered list
and the cloud IP ranges on a daemon thread, so lookups find them ready.  Lists are fetched direct:
they reveal that StealthOps runs, never what is being looked up.
Folder: `<keys dir>/feeds` (STEALTHOPS_FEEDS_DIR overrides); each list is `<name>.data` +
`<name>.meta.json` ({fetched_at, url}), written through a temp file.
"""
from __future__ import annotations

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import requests


def _replace_atomically(path: Path, data: str | bytes) -> None:
    """Write through a temp file unique to this process and thread, then os.replace: two
    concurrent refreshes (two processes, or a thread and a warm-up) never share a temp file."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        if isinstance(data, bytes):
            tmp.write_bytes(data)
        else:
            tmp.write_text(data, encoding="utf-8")
        tmp.replace(path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise

TIMEOUT = (6, 30)
RETRY_SECONDS = 300          # after a failed download, wait this long before trying that list again


@dataclass
class Feed:
    url: str
    ttl: int
    params: dict[str, str] | None = None
    headers: dict[str, str] = field(default_factory=dict)
    validate: Callable[[str], bool] | None = None


REGISTRY: dict[str, Feed] = {}
_mem: dict[str, tuple[str, float]] = {}
_errors: dict[str, tuple[str, float]] = {}
_inflight: dict[str, threading.Event] = {}
_lock = threading.Lock()
_warm_thread: threading.Thread | None = None

# Provider modules that register lists (imported by warm_up so the registry is complete).
_PROVIDER_MODULES = ("stealthops.enrichment.providers.torproject", "stealthops.enrichment.providers.abusech",
                     "stealthops.enrichment.providers.spamhaus")


def register(name: str, url: str, ttl: int, params: dict[str, str] | None = None,
             headers: dict[str, str] | None = None, validate: Callable[[str], bool] | None = None) -> None:
    REGISTRY[name] = Feed(url, ttl, params, dict(headers or {}), validate)


def feeds_dir() -> Path:
    override = os.environ.get("STEALTHOPS_FEEDS_DIR")
    if override:
        return Path(override)
    from stealthops.keystore import _keys_dir
    return _keys_dir() / "feeds"


def reset() -> None:
    """Forget everything held in memory (tests)."""
    global _warm_thread
    with _lock:
        _mem.clear()
        _errors.clear()
        _inflight.clear()
    _warm_thread = None


def _paths(name: str, base: Path | None = None) -> tuple[Path, Path]:
    base = base or feeds_dir()
    return base / f"{name}.data", base / f"{name}.meta.json"


def _read_disk(name: str) -> tuple[str, float] | None:
    data, meta = _paths(name)
    try:
        info = json.loads(meta.read_text(encoding="utf-8"))
        text = data.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None
    fetched = float(info.get("fetched_at") or 0) if isinstance(info, dict) else 0.0
    feed = REGISTRY.get(name)
    if not text or (feed and feed.validate and not feed.validate(text)):
        return None
    return text, fetched


def _write_disk(name: str, text: str, fetched: float, base: Path) -> None:
    data, meta = _paths(name, base)
    try:
        data.parent.mkdir(parents=True, exist_ok=True)
        for path, body in ((data, text), (meta, json.dumps({"fetched_at": fetched, "url": REGISTRY[name].url}))):
            _replace_atomically(path, body)
    except OSError:
        pass  # memory copy still serves this process


def _download(name: str) -> str:
    """Fetch one list; '' on success, else the error (the old copy, if any, is kept)."""
    feed = REGISTRY[name]
    base = feeds_dir()  # fixed at the start: a slow download never writes somewhere else
    try:
        response = requests.get(feed.url, params=feed.params, headers=feed.headers, timeout=TIMEOUT)
    except Exception as exc:
        error = (str(exc).splitlines() or [exc.__class__.__name__])[0][:160]
    else:
        if response.status_code >= 400:
            error = f"HTTP {response.status_code}"
        elif feed.validate and not feed.validate(response.text):
            error = "empty or unexpected list"
        else:
            now = time.time()
            with _lock:
                _mem[name] = (response.text, now)
                _errors.pop(name, None)
            _write_disk(name, response.text, now, base)
            return ""
    with _lock:
        _errors[name] = (error, time.time())
    return error


def _fetch_single_flight(name: str, wait: float) -> None:
    with _lock:
        event = _inflight.get(name)
        owner = event is None
        if owner:
            event = _inflight[name] = threading.Event()
    if not owner:
        event.wait(wait)
        return
    try:
        _download(name)
    finally:
        with _lock:
            _inflight.pop(name, None)
        event.set()


def _refresh_async(name: str) -> None:
    with _lock:
        if name in _inflight:
            return
        err = _errors.get(name)
        if err and time.time() - err[1] < RETRY_SECONDS:
            return
    threading.Thread(target=_fetch_single_flight, args=(name, 0), name=f"feed-{name}", daemon=True).start()


def get(name: str, wait: float = 30.0, download: bool = True) -> tuple[str | None, float, str]:
    """(text, fetched_at, error) for a registered list.  Stale copies are served while a
    background refresh runs; with no copy at all this waits for (or does) the download.
    download=False (checks that run inside every query): never starts a download or a refresh,
    only uses a copy on hand or waits up to `wait` for one already running (the launch warm-up)."""
    feed = REGISTRY[name]
    with _lock:
        hit = _mem.get(name)
    if hit is None:
        hit = _read_disk(name)
        if hit:
            with _lock:
                _mem.setdefault(name, hit)
    if hit:
        if download and time.time() - hit[1] > feed.ttl:
            _refresh_async(name)
        return hit[0], hit[1], ""
    if not download:
        with _lock:
            event = _inflight.get(name)
        if event is not None:
            event.wait(wait)
            with _lock:
                hit = _mem.get(name)
            if hit:
                return hit[0], hit[1], ""
        return None, 0.0, "not downloaded yet"
    with _lock:
        err = _errors.get(name)
    if err and time.time() - err[1] < RETRY_SECONDS and name not in _inflight:
        return None, 0.0, err[0]
    _fetch_single_flight(name, wait)
    with _lock:
        hit = _mem.get(name)
        err = _errors.get(name)
    if hit:
        return hit[0], hit[1], ""
    return None, 0.0, err[0] if err else "download still running"


def status() -> dict[str, Any]:
    """{name: {fetched_at, age_seconds, stale, error}} for list views and tests."""
    out: dict[str, Any] = {}
    now = time.time()
    for name, feed in REGISTRY.items():
        with _lock:
            hit = _mem.get(name)
            err = _errors.get(name)
        if hit is None:
            hit = _read_disk(name)
        out[name] = {"fetched_at": hit[1] if hit else None, "age_seconds": int(now - hit[1]) if hit else None,
                     "stale": bool(hit and now - hit[1] > feed.ttl), "error": err[0] if err else None,
                     "downloading": name in _inflight}
    return out


def _warm() -> None:
    import importlib
    for module in _PROVIDER_MODULES:
        try:
            importlib.import_module(module)
        except Exception:
            pass
    try:
        from stealthops import cloud_ranges
        cloud_ranges.ensure_loading()
    except Exception:
        pass
    names = list(REGISTRY)
    with ThreadPoolExecutor(max_workers=4) as pool:
        for name in names:
            pool.submit(_warm_one, name)


def _warm_one(name: str) -> None:
    try:
        hit = _read_disk(name)
        if hit:
            with _lock:
                _mem.setdefault(name, hit)
            if time.time() - hit[1] <= REGISTRY[name].ttl:
                return
        _fetch_single_flight(name, 60)
    except Exception:
        pass


def warm_up() -> threading.Thread | None:
    """Load and refresh every list in the background (once per process).  Never blocks."""
    global _warm_thread
    if os.environ.get("STEALTHOPS_FEEDS_WARMUP", "").strip().lower() in ("0", "off", "false", "no"):
        return None
    with _lock:
        if _warm_thread is not None:
            return _warm_thread
        _warm_thread = threading.Thread(target=_warm, name="feeds-warm-up", daemon=True)
    _warm_thread.start()
    return _warm_thread
