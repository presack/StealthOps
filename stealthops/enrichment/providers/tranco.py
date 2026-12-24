"""Tranco top-sites rank (keyless; never contacts the domain).

`/api/ranks/domain/<domain>` returns the daily ranks of the past ~30 days ({"ranks": []} when
unranked).  The public API allows about 1 request/second, so calls are spaced process-wide.
Verified live 2026-12-05.
"""

from __future__ import annotations

import threading
import time
from typing import Any

import requests
from ._shared import request_error

URL = "https://tranco-list.eu/api/ranks/domain/{}"
MIN_INTERVAL = 1.1
_lock = threading.Lock()
_last = [0.0]


def _get(url: str, proxies: dict[str, str] | None) -> requests.Response:
    kwargs: dict[str, Any] = {"timeout": (5, 15) if not proxies else (10, 25), "headers": {"accept": "application/json"}}
    if not proxies:
        return requests.get(url, **kwargs)
    with requests.Session() as session:  # Tor-routed: the environment can't reroute it
        session.trust_env = False
        return session.get(url, proxies=proxies, **kwargs)


def rank(domain: str, proxies: dict[str, str] | None = None) -> dict[str, Any]:
    for attempt in (1, 2):
        with _lock:
            wait = _last[0] + MIN_INTERVAL - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            try:
                r = _get(URL.format(domain), proxies)
            except requests.RequestException as exc:
                return {"source": "tranco", "domain": domain, "error": request_error("tranco", exc)}
            finally:
                _last[0] = time.monotonic()
        if r.status_code == 429 and attempt == 1:
            time.sleep(1.5)
            continue
        break
    if r.status_code >= 400:
        return {"source": "tranco", "domain": domain, "error": f"tranco: http {r.status_code}"}
    try:
        ranks = [x for x in (r.json().get("ranks") or []) if isinstance(x, dict) and x.get("rank")]
    except (ValueError, AttributeError):
        return {"source": "tranco", "domain": domain, "error": "tranco: invalid JSON"}
    if not ranks:
        return {"source": "tranco", "domain": domain, "ranked": False}
    latest = max(ranks, key=lambda x: str(x.get("date")))
    try:
        from datetime import date, timedelta
        cutoff = (date.fromisoformat(str(latest.get("date"))) - timedelta(days=29)).isoformat()
        window = [x for x in ranks if str(x.get("date")) >= cutoff]
    except ValueError:
        window = ranks[:30]
    return {"source": "tranco", "domain": domain, "ranked": True, "rank": latest.get("rank"),
            "date": latest.get("date"), "best_rank_30d": min(int(x["rank"]) for x in window),
            "days_ranked_30d": len({x.get("date") for x in window})}


REAL_RANK = rank  # tests stub `rank`; this keeps the real one reachable
