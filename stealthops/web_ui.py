"""FastAPI web application for StealthOps."""

from __future__ import annotations

import asyncio
import base64
import functools
import html
import os
import re
import secrets
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from stealthops.core_ops import (
    DEFAULT_ROUTE_MODE,
    ROUTE_MODE_SUMMARY,
    QueryConfig,
    StealthQueryEngine,
    internet_available,
    normalize_route_mode,
)
from stealthops.enrichment import EnrichmentManager, PROVIDER_SPECS, parse_enrichment_selection, selection_to_csv
from stealthops.tor_engine import TorEngine
from stealthops.utils import refang
from stealthops import web_render as _pages
from stealthops.web_render import (
    free_providers,
    is_file_hash,
    _render_login,
    render_enrichment_pending,
    render_results,
    STYLESHEET_TAG,
)



def web_enrich_selection(enrich_all: bool, values: list[str]) -> str:
    """'all-enabled' for the default switch; otherwise the boxes ticked plus every free provider."""
    if enrich_all:
        return "all-enabled"
    chosen = [v for v in values if v]
    return selection_to_csv(chosen + [f for f in free_providers() if f not in chosen])




def build_app(
    tor_update_mode: str = "auto",
    tor_update_manifest: str | None = None,
    prefer_system_tor: bool = False,
    route_mode: str | None = None,
    host: str = "127.0.0.1",
    allow_remote_personal: bool = False,
) -> FastAPI:
    app = FastAPI(title="StealthOps")

    training_mode = os.environ.get("TRAINING_MODE", "").strip().lower() in {"1", "true", "yes"}
    server_mode   = os.environ.get("SERVER_MODE",   "").strip().lower() in {"1", "true", "yes"}

    from stealthops import cache as _cache_module
    _cache_module.sweep()
    CACHE_TTL = _cache_module._TTL_TRAINING if training_mode else _cache_module._TTL_DEFAULT

    if training_mode:
        _training_user = os.environ.get("TRAINING_AUTH_USER", "").strip()
        _training_pass = os.environ.get("TRAINING_AUTH_PASS", "")
        if not _training_user or not _training_pass:
            raise RuntimeError("TRAINING_MODE needs TRAINING_AUTH_USER and TRAINING_AUTH_PASS set (non-empty): "
                               "without them anyone could use the dashboard and its API keys")

        @app.middleware("http")
        async def _basic_auth(request: Request, call_next):
            auth = request.headers.get("Authorization", "")
            if auth.startswith("Basic "):
                try:
                    decoded = base64.b64decode(auth[6:]).decode("utf-8", errors="replace")
                    u, _, p = decoded.partition(":")
                    if secrets.compare_digest(u, _training_user) and secrets.compare_digest(p, _training_pass):
                        return await call_next(request)
                except Exception:
                    pass
            from fastapi.responses import Response as _R
            return _R(
                "Unauthorized",
                status_code=401,
                media_type="text/plain",
                headers={"WWW-Authenticate": 'Basic realm="StealthOps"'},
            )

    _auth_module = None
    if server_mode:
        from stealthops import auth as _auth_module

        @app.middleware("http")
        async def _session_auth(request: Request, call_next):
            if request.url.path in {"/login", "/favicon.ico", "/static/web.css"}:
                return await call_next(request)
            token = request.cookies.get("so_session", "")
            username = _auth_module.get_session_user(token) if token else None
            if not username:
                from fastapi.responses import RedirectResponse
                return RedirectResponse("/login", status_code=302)
            request.state.username = username
            return await call_next(request)

    tor_engine = TorEngine(
        tor_update_mode=tor_update_mode,
        tor_update_manifest=tor_update_manifest,
        prefer_system_tor=prefer_system_tor,
    )
    # Personal mode defaults to stealth (only target contact via Tor); hosted
    # server/training deployments stay public (no Tor in the container).
    _initial_mode = ("public" if (training_mode or server_mode)
                     else normalize_route_mode(route_mode, DEFAULT_ROUTE_MODE) or DEFAULT_ROUTE_MODE)
    query_engine = StealthQueryEngine(tor_engine, QueryConfig(block_non_tor=False, route_mode=_initial_mode))
    if _initial_mode != "public":
        # Long-running server: bring Tor up in the background so the first
        # Tor-routed request doesn't pay the cold start. Never downloads.
        tor_engine.warm_up_async()

    # Sticky form choices for the single-user page (personal mode); passive-only is off by default.
    # Fetch headers is off by default, as in the console and CLI: it is the one step the target sees.
    web_state: dict[str, Any] = {"passive_only": False, "fetch_headers": False}

    def _cache_fits(payload: dict, want_headers: bool) -> bool:
        """A cached result without headers can't answer a run that asks for them."""
        return not (want_headers and (payload.get("headers") or {}).get("skipped"))

    def _form_flag(value: Any) -> bool:
        return str(value or "").strip().lower() in {"1", "true", "on", "yes"}

    def _form_mode(value: str | None) -> str:
        """The mode a form asked for; a missing or unknown value keeps the configured mode
        (never public: a form without the field must not lose the Tor routing)."""
        if training_mode:
            return "public"
        current = query_engine.config.route_mode or _initial_mode
        return normalize_route_mode(value, current) or current
    enrichment_manager = EnrichmentManager()
    _file_service: dict[str, Any] = {}

    def file_lookup_for_web(file_hash: str, fresh: bool = False) -> dict:
        """A hash typed as the target: the console's file_lookup (every malware source with a key).
        Uses this machine's keys, so SERVER_MODE (per-user keys) refuses it."""
        if "svc" not in _file_service:
            from stealthops.service import StealthService
            _file_service["svc"] = StealthService(tor_engine=tor_engine, max_result_bytes=None)
        return _file_service["svc"].file_lookup(file_hash, fresh=fresh)

    HASH_IN_SERVER_MODE = ("file hashes are looked up with this server's own keys, which SERVER_MODE does not use "
                           "(each user has their own); run StealthOps locally for hashes")
    jobs_lock = threading.Lock()
    jobs: dict[str, dict] = {}
    request_hits: dict[str, list[float]] = {}
    RATE_LIMIT_WINDOW_SECONDS = 60.0
    RATE_LIMIT_MAX_REQUESTS = int(os.environ.get("TRAINING_RATE_LIMIT", "60")) if training_mode else 20
    MAX_ACTIVE_JOBS = 20 if training_mode else 8

    def client_ip(request: Request) -> str:
        if request.client and request.client.host:
            return str(request.client.host)
        return "unknown"

    def enforce_rate_limit(ip: str) -> str:
        now = time.time()
        cutoff = now - RATE_LIMIT_WINDOW_SECONDS
        with jobs_lock:
            hits = [ts for ts in request_hits.get(ip, []) if ts >= cutoff]
            if len(hits) >= RATE_LIMIT_MAX_REQUESTS:
                request_hits[ip] = hits
                return "rate limit exceeded; please retry shortly"
            hits.append(now)
            request_hits[ip] = hits
        return ""

    def active_job_count() -> int:
        with jobs_lock:
            return sum(1 for job in jobs.values() if not bool(job.get("done")))

    def get_tor_ok() -> bool:
        if tor_engine.is_warming():
            return False  # don't block page renders on the warm-up
        if tor_engine.is_proxy_running():
            return tor_engine.verify_circuit(cached=True)
        return False

    _page_ctx = _pages.PageContext(
        server_mode=server_mode, training_mode=training_mode, tor_engine=tor_engine,
        enrichment_manager=enrichment_manager, web_state=web_state, get_tor_ok=get_tor_ok,
        reveal_keys=not (server_mode or training_mode or allow_remote_personal),
    )
    render_page = functools.partial(_pages.render_page, _page_ctx)

    _css_path = (Path(sys._MEIPASS) / "resources" if getattr(sys, "_MEIPASS", None)
                 else Path(__file__).resolve().parent / "resources") / "web.css"
    _css = _css_path.read_bytes() if _css_path.is_file() else b""

    @app.get("/static/web.css")
    def stylesheet() -> Response:
        return Response(_css, media_type="text/css", headers={"Cache-Control": "public, max-age=3600"})

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request) -> HTMLResponse:
        username = getattr(request.state, "username", "") if server_mode else ""
        user_keys = _auth_module.get_keys(username) if (server_mode and username) else {}
        user_em = EnrichmentManager(key_overrides=user_keys) if user_keys else enrichment_manager
        return HTMLResponse(
            render_page(
                route_mode=query_engine.config.route_mode,
                update_source=tor_engine.preview_update_source(),
                enrich_selection="off",
                username=username,
                enrichment_mgr=user_em,
            )
        )

    @app.post("/mode", response_class=HTMLResponse)
    def set_mode(route_mode: str = Form("")) -> HTMLResponse:
        if training_mode:
            return HTMLResponse(render_page(route_mode="public"))
        selected = _form_mode(route_mode)
        query_engine.config.route_mode = selected
        notice = f"Routing mode set to {selected}: {ROUTE_MODE_SUMMARY[selected]}."
        if selected != "public":
            tor_ok = tor_engine.ensure_tor()
            if tor_ok:
                notice += " Tor route verified."
            else:
                notice += f" Tor is unavailable: {tor_engine.last_error or 'unknown error'}"
        return HTMLResponse(
            render_page(
                route_mode=selected,
                notice=notice,
                update_source=tor_engine.preview_update_source(),
                enrich_selection="off",
            )
        )

    @app.post("/query", response_class=HTMLResponse)
    async def query(
        request: Request,
        target: str = Form(...),
        route_mode: str = Form(""),
    ) -> HTMLResponse:
        form = await request.form()
        # Lookups, Tor start-up and SQLite block: run them off the event loop.
        return await asyncio.to_thread(_query_sync, request, form, target, route_mode)

    def _query_sync(request: Request, form: Any, target: str, route_mode: str) -> HTMLResponse:
        target = refang(target.strip())
        enrich_all = str(form.get("enrich_all", "")).strip().lower() in {"1", "true", "on", "yes"}
        enrich_values = [str(v) for v in form.getlist("enrich")]
        enrich_selection = web_enrich_selection(enrich_all, enrich_values)
        ip = client_ip(request)
        rate_limit_error = enforce_rate_limit(ip)
        if rate_limit_error:
            return HTMLResponse(
                render_page(
                    target=target,
                    route_mode=_form_mode(route_mode),
                    error=rate_limit_error,
                    update_source=tor_engine.preview_update_source(),
                    enrich_selection=enrich_selection,
                )
            )
        selected_mode = _form_mode(route_mode)
        passive = (not training_mode) and _form_flag(form.get("passive_only"))
        web_state["passive_only"] = passive
        want_headers = _form_flag(form.get("fetch_headers"))
        web_state["fetch_headers"] = want_headers
        # A per-request engine, like /query/start: one form post must not change the mode,
        # blocking or passive setting of the shared engine for everything after it.
        local_engine = StealthQueryEngine(tor_engine, QueryConfig(
            block_non_tor=selected_mode != "public", route_mode=selected_mode, passive_only=passive))
        if is_file_hash(target):
            if server_mode:
                return HTMLResponse(render_page(target=target, route_mode=selected_mode,
                                                error=HASH_IN_SERVER_MODE,
                                                update_source=tor_engine.preview_update_source(),
                                                enrich_selection=enrich_selection))
            return HTMLResponse(render_page(results={"file_lookup": file_lookup_for_web(target)}, target=target,
                                            route_mode=selected_mode,
                                            update_source=tor_engine.preview_update_source(),
                                            enrich_selection=enrich_selection))
        if selected_mode != "public":
            tor_engine.ensure_tor()
        try:
            results = local_engine.run_all(target.strip(), include_headers=want_headers and not passive)
            if parse_enrichment_selection(enrich_selection):
                results["enrichment"] = enrichment_manager.run(target.strip(), enrich_selection, passive_only=passive)
            notice = ""
            if selected_mode != "public" and not tor_engine.verify_circuit(cached=True):
                notice = f"{selected_mode.capitalize()} mode selected, but Tor is not verified: {tor_engine.last_error or 'unknown error'}"
            return HTMLResponse(
                render_page(
                    results=results,
                    target=target,
                    route_mode=selected_mode,
                    notice=notice,
                    update_source=tor_engine.preview_update_source(),
                    enrich_selection=enrich_selection,
                )
            )
        except Exception as exc:
            return HTMLResponse(
                render_page(
                    target=target,
                    route_mode=selected_mode,
                    error=str(exc),
                    update_source=tor_engine.preview_update_source(),
                    enrich_selection=enrich_selection,
                )
            )

    @app.post("/query/start", response_class=JSONResponse)
    async def query_start(
        request: Request,
        target: str = Form(...),
        route_mode: str = Form(""),
    ) -> JSONResponse:
        form = await request.form()
        return await asyncio.to_thread(_query_start_sync, request, form, target, route_mode)

    def _query_start_sync(request: Request, form: Any, target: str, route_mode: str) -> JSONResponse:
        enrich_all = str(form.get("enrich_all", "")).strip().lower() in {"1", "true", "on", "yes"}
        enrich_values = [str(v) for v in form.getlist("enrich")]
        enrich_selection = web_enrich_selection(training_mode or enrich_all, enrich_values)
        ip = client_ip(request)
        rate_limit_error = enforce_rate_limit(ip)
        if rate_limit_error:
            return JSONResponse({"error": rate_limit_error, "job_id": ""}, status_code=429)
        if active_job_count() >= MAX_ACTIVE_JOBS:
            return JSONResponse(
                {"error": "server is busy; too many concurrent queries", "job_id": ""},
                status_code=503,
            )
        if not internet_available(timeout=1.0):
            return JSONResponse(
                {
                    "error": "internet connectivity check failed (no network route detected)",
                    "job_id": "",
                },
                status_code=503,
            )
        selected_mode = _form_mode(route_mode)
        target_value = refang(target.strip())
        force_refresh = str(form.get("force_refresh", "")).strip() == "1"
        passive = (not training_mode) and _form_flag(form.get("passive_only"))
        web_state["passive_only"] = passive
        want_headers = _form_flag(form.get("fetch_headers"))
        web_state["fetch_headers"] = want_headers
        full_scope = "full-passive" if passive else "full"
        core_scope = _cache_module.core_scope(passive)
        session_username = getattr(request.state, "username", "") if server_mode else ""
        job_id = uuid.uuid4().hex

        if is_file_hash(target_value):   # a file hash: file_lookup, not DNS / RDAP / providers
            if server_mode:
                return JSONResponse({"error": HASH_IN_SERVER_MODE, "job_id": ""}, status_code=400)
            with jobs_lock:
                jobs[job_id] = {"done": False, "error": "", "results": {}, "target": target_value,
                                "route_mode": selected_mode, "enrich_selection": "off", "cached_at": 0,
                                "updated_at": time.time()}

            def file_worker() -> None:
                try:
                    env = file_lookup_for_web(target_value, fresh=force_refresh)
                    update = {"results": {"file_lookup": env}, "done": True}
                except Exception as exc:
                    update = {"error": str(exc), "done": True}
                with jobs_lock:
                    if job_id in jobs:
                        jobs[job_id].update(update, updated_at=time.time())

            threading.Thread(target=file_worker, daemon=True).start()
            return JSONResponse({"job_id": job_id})

        # Cache fast-path for personal / server mode: only when NO enrichment is requested.
        # When enrichment is requested the worker always runs so new providers can be fetched
        # and merged with any previously cached provider results.
        if not training_mode and not force_refresh and not parse_enrichment_selection(enrich_selection):
            hit = _cache_module.get(target_value, full_scope, ttl=CACHE_TTL)
            if hit is not None and _cache_fits(hit[0], want_headers):
                cached_payload, cached_at_ts = hit
                with jobs_lock:
                    jobs[job_id] = {
                        "done": True,
                        "error": "",
                        "results": cached_payload,
                        "target": target_value,
                        "route_mode": selected_mode,
                        "enrich_selection": enrich_selection,
                        "cached_at": cached_at_ts,
                        "updated_at": time.time(),
                    }
                return JSONResponse({"job_id": job_id})

        with jobs_lock:
            jobs[job_id] = {
                "done": False,
                "error": "",
                "results": {},
                "target": target_value,
                "route_mode": selected_mode,
                "enrich_selection": enrich_selection,
                "cached_at": 0,
                "updated_at": time.time(),
            }

        def worker() -> None:
            local_engine = StealthQueryEngine(
                tor_engine,
                QueryConfig(
                    block_non_tor=selected_mode != "public",
                    route_mode=selected_mode,
                    passive_only=passive,
                ),
            )
            if selected_mode != "public":
                tor_engine.ensure_tor()

            # Per-user enrichment manager for SERVER_MODE
            if server_mode and session_username:
                user_keys = _auth_module.get_keys(session_username)
                local_enrich = EnrichmentManager(key_overrides=user_keys) if user_keys else enrichment_manager
            else:
                local_enrich = enrichment_manager

            def on_update(snapshot: dict) -> None:
                with jobs_lock:
                    if job_id not in jobs:
                        return
                    jobs[job_id]["results"] = snapshot
                    jobs[job_id]["updated_at"] = time.time()

            try:
                if training_mode:
                    cached_core = _cache_module.get(target_value, "core", ttl=CACHE_TTL)
                    if cached_core is not None and _cache_fits(cached_core[0], want_headers):
                        final = dict(cached_core[0])
                    else:
                        final = local_engine.run_all_staged(target_value, on_update=on_update,
                                                            include_headers=want_headers)
                        _cache_module.put(target_value, "core", {k: v for k, v in final.items() if k != "enrichment"})
                    resolved = local_enrich.resolve_requested("all-enabled")
                    providers_out: dict = {}
                    for pname in resolved:
                        cached_payload = _cache_module.get(target_value, pname, ttl=CACHE_TTL)
                        if cached_payload is not None and not cached_payload[0].get("error"):
                            providers_out[pname] = cached_payload[0]
                        else:
                            payload = local_enrich.run_one(target_value, pname)
                            if not payload.get("error"):  # budget / rate-limit errors never stick
                                _cache_module.put(target_value, pname, payload)
                            providers_out[pname] = payload
                    final["enrichment"] = {
                        "enabled": True,
                        "selection": ["all-enabled"],
                        "resolved": resolved,
                        "providers": providers_out,
                        "skipped": [],
                    }
                    with jobs_lock:
                        if job_id in jobs:
                            jobs[job_id]["results"] = final
                            jobs[job_id]["done"] = True
                            jobs[job_id]["updated_at"] = time.time()
                else:
                    # Personal / server mode.
                    # Core: use per-target cache so repeat enrichment runs don't re-fetch DNS/WHOIS.
                    cached_core = None if force_refresh else _cache_module.get(target_value, core_scope, ttl=CACHE_TTL)
                    if cached_core is not None and not _cache_fits(cached_core[0], want_headers):
                        cached_core = None
                    if cached_core is not None:
                        final = dict(cached_core[0])
                        on_update(final)
                        with jobs_lock:
                            if job_id in jobs:
                                jobs[job_id]["cached_at"] = int(cached_core[1])
                    else:
                        final = local_engine.run_all_staged(target_value, on_update=on_update,
                                                            include_headers=want_headers)
                        _cache_module.put(target_value, core_scope, {k: v for k, v in final.items() if k != "enrichment"})

                    # Enrichment: per-provider cache so each provider is fetched at most once per TTL.
                    # force_refresh bypasses all caches and only shows providers selected this run.
                    providers_out: dict = {}
                    skipped: list = []
                    if parse_enrichment_selection(enrich_selection):
                        # Per-provider cache, errors never cached, passive-aware (non-passive providers skipped).
                        enrichment = local_enrich.run_cached(target_value, enrich_selection, passive_only=passive,
                                                             fresh=force_refresh)
                        for pname, payload in (enrichment.get("providers") or {}).items():
                            if isinstance(payload, dict):
                                payload.pop("_cached_at", None)
                            providers_out[pname] = payload
                        skipped = enrichment.get("skipped") or []

                    # Merge previously cached providers from other runs (skipped on force_refresh).
                    existing_full = None if force_refresh else _cache_module.get(target_value, full_scope, ttl=CACHE_TTL)
                    if existing_full:
                        for pname, pdata in existing_full[0].get("enrichment", {}).get("providers", {}).items():
                            if pname not in providers_out:
                                providers_out[pname] = pdata

                    if providers_out:
                        final["enrichment"] = {
                            "enabled": True,
                            "selection": parse_enrichment_selection(enrich_selection) or [],
                            "resolved": list(providers_out.keys()),
                            "providers": providers_out,
                            "skipped": skipped,
                        }
                        if passive:
                            final["enrichment"]["passive_only"] = True
                    _cache_module.put(target_value, full_scope, final)
                    with jobs_lock:
                        if job_id in jobs:
                            jobs[job_id]["results"] = final
                            jobs[job_id]["done"] = True
                            jobs[job_id]["updated_at"] = time.time()
            except Exception as exc:
                with jobs_lock:
                    if job_id in jobs:
                        jobs[job_id]["error"] = str(exc)
                        jobs[job_id]["done"] = True
                        jobs[job_id]["updated_at"] = time.time()

        threading.Thread(target=worker, daemon=True).start()
        return JSONResponse({"job_id": job_id})

    @app.get("/query/status/{job_id}", response_class=JSONResponse)
    def query_status(job_id: str) -> JSONResponse:
        with jobs_lock:
            job = jobs.get(job_id)
            if not job:
                return JSONResponse({"done": True, "error": "job not found", "html": "<p class='text-red-400'>Query job not found.</p>"}, status_code=404)
            if job.get("bulk"):
                return JSONResponse({"done": True, "error": "use /bulk/status for bulk jobs", "html": ""}, status_code=400)
            results = job.get("results", {})
            done = bool(job.get("done"))
            error = str(job.get("error") or "")
            enrich_selection = str(job.get("enrich_selection") or "off")
            job_cached_at = int(job.get("cached_at") or 0)

        html_fragment = ""
        if error:
            html_fragment = f"<p class='text-red-400'>{html.escape(error)}</p>"
        elif results:
            cached_at = job_cached_at
            html_fragment = render_results(results, False, job_id=job_id if done else "", cached_at=cached_at if done else 0)
            enrichment_ready = bool(
                isinstance(results, dict)
                and isinstance(results.get("enrichment"), dict)
                and results.get("enrichment", {}).get("enabled")
            )
            if parse_enrichment_selection(enrich_selection) and not enrichment_ready:
                html_fragment += render_enrichment_pending(enrich_selection)
        else:
            html_fragment = "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'><p class='text-slate-300'>Collecting results...</p></section>"
            html_fragment += render_enrichment_pending(enrich_selection)

        return JSONResponse({"done": done, "error": error, "html": html_fragment})

    @app.post("/query/headers/{job_id}", response_class=JSONResponse)
    async def query_headers_retry(job_id: str, request: Request) -> JSONResponse:
        """Re-run only the header fetch for a finished query (the Retry link next to a failed fetch).
        Same route policy as the query: through Tor in stealth/strict, never falling back to direct."""
        with jobs_lock:
            job = jobs.get(job_id)
            if not job:
                return JSONResponse({"error": "query not found (results expire; run it again)"}, status_code=404)
            if not job.get("done") or job.get("bulk"):
                return JSONResponse({"error": "query still running"}, status_code=409)
            results = dict(job.get("results") or {})
            target_value = str(job.get("target") or "")
            selected_mode = _form_mode(str(job.get("route_mode") or "stealth"))
        if results.get("passive_only") or results.get("asn_query"):
            return JSONResponse({"error": "no header fetch for this query"}, status_code=400)
        ip = client_ip(request)
        rate_limit_error = enforce_rate_limit(ip)
        if rate_limit_error:
            return JSONResponse({"error": rate_limit_error}, status_code=429)

        def fetch() -> dict:
            engine = StealthQueryEngine(
                tor_engine,
                QueryConfig(block_non_tor=selected_mode != "public", route_mode=selected_mode),
            )
            if engine.uses_tor("target"):
                tor_engine.ensure_tor()
            return engine.header_inspect(target_value)

        headers = await asyncio.to_thread(fetch)
        results["headers"] = headers
        with jobs_lock:
            if job_id in jobs:
                jobs[job_id]["results"] = results
                jobs[job_id]["updated_at"] = time.time()
        if not headers.get("header_error") and not training_mode:
            full_scope = "full-passive" if results.get("passive_only") else "full"
            _cache_module.put(target_value, full_scope, results)
        return JSONResponse({"html": render_results(results, False, job_id=job_id), "ok": not headers.get("header_error")})

    _wayback_services: dict[str, Any] = {}

    def _wayback_service(mode: str) -> Any:
        """One StealthService per route mode for the Wayback URL list (keyless; the job's mode decides
        whether archive.org is reached through Tor)."""
        if mode not in _wayback_services:
            from stealthops.service import StealthService
            _wayback_services[mode] = StealthService(tor_engine=tor_engine, route_mode=mode, max_result_bytes=None)
        return _wayback_services[mode]

    def _wayback_job(job_id: str) -> tuple[dict | None, dict | None, JSONResponse | None]:
        """(job, the job's Wayback payload, error response).  Call with jobs_lock held."""
        job = jobs.get(job_id)
        if not job:
            return None, None, JSONResponse({"error": "query not found (results expire; run it again)"},
                                            status_code=404)
        if not job.get("done") or job.get("bulk"):
            return None, None, JSONResponse({"error": "query still running"}, status_code=409)
        payload = (((job.get("results") or {}).get("enrichment") or {}).get("providers") or {}).get("wayback")
        if not isinstance(payload, dict) or not payload.get("domain"):
            return None, None, JSONResponse({"error": "no Wayback result for this query"}, status_code=400)
        return job, payload, None

    @app.post("/query/wayback-urls/{job_id}", response_class=JSONResponse)
    async def query_wayback_urls(job_id: str, request: Request) -> JSONResponse:
        """Fetch the archived-URL list a lookup leaves out (25-60 s) in the background; the page polls
        GET of the same path.  archive.org only: the site is never contacted."""
        rate_limit_error = enforce_rate_limit(client_ip(request))
        if rate_limit_error:
            return JSONResponse({"error": rate_limit_error}, status_code=429)
        with jobs_lock:
            job, payload, problem = _wayback_job(job_id)
            if problem:
                return problem
            domain = str(payload["domain"])
            mode = _form_mode(str(job.get("route_mode") or "stealth"))
            start = not payload.get("_urls_pending")
            payload["_urls_pending"] = True
            payload.pop("_urls_error", None)
            page = render_results(job.get("results") or {}, False, job_id=job_id)   # under the lock: the
            # fetch thread changes the same payload when it finishes

        def fetch() -> None:
            try:
                env = _wayback_service(mode).wayback_urls(domain)
            except Exception as exc:  # noqa: BLE001 - shown in the panel
                env = {"error": f"{type(exc).__name__}"}
            with jobs_lock:
                current = jobs.get(job_id)
                target = (((current or {}).get("results") or {}).get("enrichment") or {}).get("providers", {}).get(
                    "wayback") if current else None
                if not isinstance(target, dict):
                    return
                target.pop("_urls_pending", None)
                if env.get("error"):
                    target["_urls_error"] = ("Wayback did not answer (" + str(env["error"])[:160]
                                             + "): it is often overloaded, try again in a few minutes.")
                    return
                data = ((env.get("results") or {}).get("wayback") or {}).get("data") or {}
                for key in ("urls", "unique_urls", "url_cap_hit", "subdomains", "notable_subdomains",
                            "notable_paths"):
                    if key in data:
                        target[key] = data[key]
                if data.get("url_discovery_error"):
                    target["url_discovery_error"] = data["url_discovery_error"]
                target.pop("url_list_note", None)
                current["updated_at"] = time.time()

        if start:
            threading.Thread(target=fetch, daemon=True, name="wayback-urls").start()
        return JSONResponse({"html": page, "done": False})

    @app.get("/query/wayback-urls/{job_id}", response_class=JSONResponse)
    def query_wayback_urls_status(job_id: str) -> JSONResponse:
        with jobs_lock:
            job, payload, problem = _wayback_job(job_id)
            if problem:
                return problem
            done = not payload.get("_urls_pending")
            results = job.get("results") or {}
            page = render_results(results, False, job_id=job_id)
        return JSONResponse({"html": page, "done": done})

    @app.get("/query/report/{job_id}")
    def query_report(job_id: str) -> Response:
        with jobs_lock:
            job = jobs.get(job_id)
        if not job:
            return JSONResponse({"error": "job not found"}, status_code=404)
        if not job.get("done"):
            return JSONResponse({"error": "query not yet complete"}, status_code=409)
        results = job.get("results", {})
        target = str(job.get("target", "unknown"))
        route_mode = str(job.get("route_mode", "public"))
        try:
            from stealthops.report import generate_report
            tmp_fd, tmp_path = tempfile.mkstemp(suffix=".pdf")
            os.close(tmp_fd)
            try:
                generate_report(target, results, out_path=tmp_path, route_mode=route_mode)
                with open(tmp_path, "rb") as f:
                    pdf_bytes = f.read()
            finally:
                try:
                    os.unlink(tmp_path)
                except Exception:
                    pass
            safe_target = re.sub(r"[^\w.\-]", "_", target)
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            filename = f"stealthops-{safe_target}-{ts}.pdf"
            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=500)

    # ── Bulk triage ───────────────────────────────────────────────────────────

    @app.get("/bulk", response_class=HTMLResponse)
    def bulk_page(request: Request) -> HTMLResponse:
        username = getattr(request.state, "username", "") if server_mode else ""
        user_keys = _auth_module.get_keys(username) if (server_mode and username) else {}
        enrich_mgr = EnrichmentManager(key_overrides=user_keys) if user_keys else enrichment_manager
        providers = enrich_mgr.provider_status()
        max_targets = 20 if training_mode else 50

        from stealthops.bulk import TRIAGE_COLUMNS, TRIAGE_PRESET_PROVIDERS
        if training_mode:
            enabled_names = sorted(
                name for name, item in providers.items()
                if item.get("has_key") and item.get("adapter_ready")
            )
            provider_strip = (
                "<div class='mt-3 flex flex-wrap gap-2 items-center'>"
                + "".join(
                    f"<span class='px-2 py-1 rounded-md border border-emerald-700 bg-emerald-900/30 text-emerald-200 text-xs'>{html.escape(name)}</span>"
                    for name in enabled_names
                )
                + (
                    "<span class='text-xs text-slate-400 self-center ml-1'>All enabled providers will run automatically.</span>"
                    if enabled_names else
                    "<span class='text-xs text-slate-400'>No enrichment providers configured.</span>"
                )
                + "</div>"
            )
        else:
            provider_labels: list[str] = []
            for name in sorted(PROVIDER_SPECS.keys()):
                item = providers.get(name, {})
                has_key = bool(item.get("has_key"))
                adapter_ready = bool(item.get("adapter_ready"))
                if item.get("opt_in"):
                    continue  # scarce-quota providers would be drained by a bulk run
                checked = "checked" if (name in TRIAGE_PRESET_PROVIDERS and has_key and adapter_ready) else ""
                disabled = "" if has_key and adapter_ready else "disabled"
                chip_class = (
                    "border-emerald-500 bg-emerald-900/30 text-emerald-200"
                    if has_key and adapter_ready
                    else ("border-amber-500 bg-amber-900/20 text-amber-200" if has_key else "border-slate-700 bg-slate-900/50 text-slate-400")
                )
                provider_labels.append(
                    "<label data-provider-chip='1' class='inline-flex items-center gap-2 px-2 py-1 rounded-md border transition "
                    + chip_class
                    + "'>"
                    + f"<input type='checkbox' name='enrich' value='{html.escape(name)}' {checked} {disabled} class='accent-cyan-500' />"
                    + f"<span class='text-xs'>{html.escape(name)}</span>"
                    + "</label>"
                )
            provider_strip = (
                "<div class='mt-3 flex flex-wrap gap-2'>"
                + "".join(provider_labels)
                + "</div>"
            )

        _settings_nav_bulk = ""
        if server_mode and username:
            _settings_nav_bulk = (
                f"<a href='/settings' class='flex items-center gap-1.5 px-3 py-1.5 rounded-lg "
                f"bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm text-slate-200'>"
                f"<span class='text-slate-400 text-base leading-none'>⚙</span>"
                f"<span>{html.escape(username)}</span>"
                f"</a>"
                f"<form method='post' action='/logout' style='display:inline'>"
                f"<button class='text-sm text-slate-400 hover:text-white'>Sign out</button>"
                f"</form>"
            )
        elif not training_mode:
            _settings_nav_bulk = (
                "<a href='/settings' class='text-slate-400 hover:text-slate-100 text-2xl leading-none' title='Settings'>⚙</a>"
            )

        columns_preview = ", ".join(TRIAGE_COLUMNS)
        return HTMLResponse(f"""<!doctype html>
<html>
<head>
  <meta charset='utf-8' />
  <meta name='viewport' content='width=device-width, initial-scale=1' />
  <title>StealthOps — Bulk Triage</title>
  {STYLESHEET_TAG}
</head>
<body class='bg-slate-950 text-slate-100 min-h-screen'>
  <main class='max-w-6xl mx-auto p-6'>
    <header class='flex items-center justify-between mb-8'>
      <div>
        <a href='/' class='hover:opacity-80 transition-opacity'>
          <h1 class='text-3xl font-bold tracking-tight'>StealthOps</h1>
        </a>
        <p class='text-slate-400 text-xs mt-1'>Bulk indicator triage</p>
      </div>
      <div class='flex items-center gap-3'>
        <a href='/download' class='text-slate-400 hover:text-slate-100 text-sm leading-none' title='Download / Install StealthOps'>&#8595; Install</a>
        {_settings_nav_bulk}
      </div>
    </header>

    <section class='bg-slate-800/70 rounded-xl p-5 shadow-xl'>
      <h2 class='text-lg font-semibold mb-1'>Bulk Indicator Triage</h2>
      <p class='text-sm text-slate-400 mb-4'>
        Paste one indicator per line — IPs, domains, or ASNs (e.g. <code class='text-slate-300'>AS15169</code>).
        Up to {max_targets} targets per job. Exports a CSV with key triage fields for each indicator.
      </p>

      <div id='form-area'>
        <form id='bulk-form' class='space-y-4'>
          <textarea id='targets' name='targets' rows='10' required
            placeholder='8.8.8.8&#10;example.com&#10;AS15169'
            class='w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 font-mono text-sm resize-y'></textarea>
          {provider_strip}
          <input type='hidden' name='route_mode' value='public' />
          <div class='flex items-center gap-4'>
            <button type='submit' class='px-4 py-2 rounded-lg font-semibold text-white bg-cyan-600 hover:bg-cyan-500'>
              Run Bulk Triage
            </button>
            <span class='text-xs text-slate-500'>CSV columns: {html.escape(columns_preview)}</span>
          </div>
        </form>
      </div>

      <div id='progress-area' class='hidden mt-2'>
        <p class='text-slate-300 mb-3 text-sm'>Processing indicators...</p>
        <div class='bg-slate-900 rounded-lg h-3 overflow-hidden mb-2'>
          <div id='progress-fill' class='bg-cyan-500 h-full transition-all duration-300' style='width:0%'></div>
        </div>
        <p id='progress-text' class='text-sm text-slate-400'>0 of 0 complete</p>
      </div>

      <div id='done-area' class='hidden mt-4'>
        <div class='flex items-center gap-4'>
          <span class='text-emerald-400 font-semibold'>&#10003; Complete</span>
          <a id='download-link' href='#'
            class='px-4 py-2 rounded-lg font-semibold text-white bg-emerald-600 hover:bg-emerald-500'>
            Download CSV
          </a>
          <button id='new-batch-btn' type='button'
            class='text-sm text-slate-400 hover:text-slate-100'>
            New batch
          </button>
        </div>
        <p id='error-msg' class='text-red-400 mt-2 hidden'></p>
      </div>
    </section>
  </main>

  <script>
    (function() {{
      var form = document.getElementById('bulk-form');
      var formArea = document.getElementById('form-area');
      var progressArea = document.getElementById('progress-area');
      var progressFill = document.getElementById('progress-fill');
      var progressText = document.getElementById('progress-text');
      var doneArea = document.getElementById('done-area');
      var downloadLink = document.getElementById('download-link');
      var errorMsg = document.getElementById('error-msg');
      var newBatchBtn = document.getElementById('new-batch-btn');
      var pollTimer = null;

      newBatchBtn.addEventListener('click', function() {{
        doneArea.classList.add('hidden');
        errorMsg.classList.add('hidden');
        formArea.classList.remove('hidden');
        downloadLink.href = '#';
      }});

      form.addEventListener('submit', function(e) {{
        e.preventDefault();
        var data = new FormData(form);
        formArea.classList.add('hidden');
        progressArea.classList.remove('hidden');
        doneArea.classList.add('hidden');

        fetch('/bulk/start', {{method: 'POST', body: data, headers: {{ 'X-CSRF-Token': (document.querySelector('meta[name=csrf-token]') || {{}}).content || '' }}}})
          .then(function(r) {{ return r.json(); }})
          .then(function(res) {{
            if (res.error) {{
              progressArea.classList.add('hidden');
              formArea.classList.remove('hidden');
              alert('Error: ' + res.error);
              return;
            }}
            var jobId = res.job_id;
            var count = res.count;
            progressText.textContent = '0 of ' + count + ' complete';
            pollTimer = setInterval(function() {{
              fetch('/bulk/status/' + jobId)
                .then(function(r) {{ return r.json(); }})
                .then(function(s) {{
                  if (s.total > 0) {{
                    var pct = Math.round(s.completed / s.total * 100);
                    progressFill.style.width = pct + '%';
                    progressText.textContent = s.completed + ' of ' + s.total + ' complete';
                  }}
                  if (s.done) {{
                    clearInterval(pollTimer);
                    progressArea.classList.add('hidden');
                    doneArea.classList.remove('hidden');
                    if (s.error) {{
                      errorMsg.textContent = 'Error: ' + s.error;
                      errorMsg.classList.remove('hidden');
                    }} else {{
                      downloadLink.href = '/bulk/download/' + jobId;
                    }}
                  }}
                }})
                .catch(function() {{ clearInterval(pollTimer); }});
            }}, 500);
          }})
          .catch(function(err) {{
            clearInterval(pollTimer);
            progressArea.classList.add('hidden');
            formArea.classList.remove('hidden');
            alert('Request failed: ' + err);
          }});
      }});
    }})();
  </script>
</body>
</html>""")

    @app.post("/bulk/start", response_class=JSONResponse)
    async def bulk_start(request: Request) -> JSONResponse:
        form = await request.form()
        return await asyncio.to_thread(_bulk_start_sync, request, form)

    def _bulk_start_sync(request: Request, form: Any) -> JSONResponse:
        ip = client_ip(request)
        rate_limit_error = enforce_rate_limit(ip)
        if rate_limit_error:
            return JSONResponse({"error": rate_limit_error, "job_id": ""}, status_code=429)
        if not internet_available(timeout=1.0):
            return JSONResponse({"error": "internet connectivity check failed", "job_id": ""}, status_code=503)

        targets_raw = str(form.get("targets", "")).strip()
        targets = list(dict.fromkeys(refang(t.strip()) for t in targets_raw.splitlines() if t.strip()))

        max_targets = 20 if training_mode else 50
        if not targets:
            return JSONResponse({"error": "no targets provided", "job_id": ""}, status_code=400)
        if len(targets) > max_targets:
            return JSONResponse(
                {"error": f"maximum {max_targets} targets per bulk job", "job_id": ""},
                status_code=400,
            )

        enrich_values = [str(v) for v in form.getlist("enrich")]
        enrich_selection = "all-enabled" if training_mode else selection_to_csv(enrich_values)
        session_username = getattr(request.state, "username", "") if server_mode else ""

        job_id = uuid.uuid4().hex
        with jobs_lock:
            jobs[job_id] = {
                "done": False,
                "error": "",
                "results": {},
                "bulk": True,
                "bulk_rows": [],
                "bulk_targets": targets,
                "bulk_completed": 0,
                "bulk_total": len(targets),
                "target": f"bulk:{len(targets)}",
                "route_mode": "public",
                "enrich_selection": enrich_selection,
                "cached_at": 0,
                "updated_at": time.time(),
            }

        def worker() -> None:
            local_engine = StealthQueryEngine(
                tor_engine,
                QueryConfig(block_non_tor=False, route_mode="public"),
            )
            if server_mode and session_username:
                user_keys = _auth_module.get_keys(session_username)
                local_enrich = EnrichmentManager(key_overrides=user_keys) if user_keys else enrichment_manager
            else:
                local_enrich = enrichment_manager

            def on_progress(done: int, total: int) -> None:
                with jobs_lock:
                    if job_id in jobs:
                        jobs[job_id]["bulk_completed"] = done
                        jobs[job_id]["updated_at"] = time.time()

            try:
                from stealthops.bulk import bulk_query as _bulk_query
                rows = _bulk_query(
                    targets,
                    local_engine,
                    local_enrich,
                    enrich_selection=enrich_selection,
                    force_refresh=False,
                    on_progress=on_progress,
                )
                with jobs_lock:
                    if job_id in jobs:
                        jobs[job_id]["bulk_rows"] = rows
                        jobs[job_id]["done"] = True
                        jobs[job_id]["updated_at"] = time.time()
            except Exception as exc:
                with jobs_lock:
                    if job_id in jobs:
                        jobs[job_id]["error"] = str(exc)
                        jobs[job_id]["done"] = True
                        jobs[job_id]["updated_at"] = time.time()

        threading.Thread(target=worker, daemon=True).start()
        return JSONResponse({"job_id": job_id, "count": len(targets)})

    @app.get("/bulk/status/{job_id}", response_class=JSONResponse)
    def bulk_status(job_id: str) -> JSONResponse:
        with jobs_lock:
            job = jobs.get(job_id)
        if not job:
            return JSONResponse({"done": True, "error": "job not found"}, status_code=404)
        return JSONResponse({
            "done": bool(job.get("done")),
            "completed": int(job.get("bulk_completed", 0)),
            "total": int(job.get("bulk_total", 0)),
            "error": str(job.get("error") or ""),
        })

    @app.get("/bulk/download/{job_id}")
    def bulk_download(job_id: str) -> Response:
        with jobs_lock:
            job = jobs.get(job_id)
        if not job:
            return JSONResponse({"error": "job not found"}, status_code=404)
        if not job.get("done"):
            return JSONResponse({"error": "job not yet complete"}, status_code=409)
        if job.get("error"):
            return JSONResponse({"error": job["error"]}, status_code=500)
        rows = job.get("bulk_rows") or []
        from stealthops.bulk import write_csv_bytes as _write_csv_bytes
        csv_bytes = _write_csv_bytes(rows)
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        filename = f"stealthops-bulk-{ts}.csv"
        return Response(
            content=csv_bytes,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    # ── End bulk triage ────────────────────────────────────────────────────────

    @app.post("/tor/manage", response_class=HTMLResponse)
    def tor_manage(
        force_update: str | None = Form(None),
        confirm_download: str | None = Form(None),
    ) -> HTMLResponse:
        if not confirm_download:
            message = "Confirm download checked was not selected. Review source and confirm to proceed."
        else:
            message = tor_engine.manage_tor_runtime(force_update=bool(force_update))
        return HTMLResponse(
            render_page(
                route_mode=query_engine.config.route_mode,
                notice=message,
                update_source=tor_engine.preview_update_source(refresh=True),
            )
        )

    from stealthops.keystore import WIZARD_ORDER as _WIZARD_ORDER
    _SETTINGS_PROVIDER_ORDER = list(_WIZARD_ORDER)
    # Single-user-licensed providers (e.g. Validin) are hidden on shared deployments.
    if server_mode or training_mode:
        _SETTINGS_PROVIDER_ORDER = [
            p for p in _SETTINGS_PROVIDER_ORDER
            if not getattr(PROVIDER_SPECS.get(p), "personal_only", False)
        ]



    _page_ctx.auth_module = _auth_module
    _page_ctx.settings_provider_order = _SETTINGS_PROVIDER_ORDER
    _render_settings_page = functools.partial(_pages._render_settings_page, _page_ctx)

    @app.get("/settings", response_class=HTMLResponse)
    def settings_get(request: Request) -> HTMLResponse:
        if training_mode:
            return HTMLResponse("Not available in training mode.", status_code=404)
        return HTMLResponse(_render_settings_page(request))

    @app.post("/settings", response_class=HTMLResponse)
    async def settings_post(request: Request) -> HTMLResponse:
        if training_mode:
            return HTMLResponse("Not available in training mode.", status_code=404)
        form_data = await request.form()
        username = getattr(request.state, "username", "") if server_mode else ""
        try:
            changes = await asyncio.to_thread(_save_settings, form_data, username)
        except OSError as exc:  # keystore.KeyStoreError: keys.env unreadable / unwritable
            return HTMLResponse(_render_settings_page(request, error=f"Not saved: {exc}"))
        notice = f"{changes} key(s) updated." if changes else "No changes made."
        return HTMLResponse(_render_settings_page(request, notice=notice))

    def _save_settings(form_data: Any, username: str) -> int:
        changes = 0

        # Config entries (non-key settings, personal mode only — server mode uses env vars)
        if not server_mode:
            try:
                from stealthops.keystore import set_config as _ks_set_cfg, delete_config as _ks_del_cfg, CONFIG_ENTRIES as _KS_CFG
            except ImportError:
                _KS_CFG = []
                def _ks_set_cfg(name: str, value: str) -> bool: return False  # type: ignore[misc]
                def _ks_del_cfg(name: str) -> bool: return False  # type: ignore[misc]
            for cfg_entry in _KS_CFG:
                cfg_field = f"cfg_{cfg_entry['name']}"
                if str(form_data.get(f"clear_{cfg_field}", "")).strip():
                    _ks_del_cfg(cfg_entry["name"])
                    changes += 1
                    continue
                value = str(form_data.get(cfg_field, "")).strip()
                if value:
                    _ks_set_cfg(cfg_entry["name"], value)
                    changes += 1

        from stealthops.keystore import is_optional_key as _optional_key
        for provider in _SETTINGS_PROVIDER_ORDER:
            spec = PROVIDER_SPECS.get(provider)
            if not spec or not (spec.env_vars or (_optional_key(provider) and not server_mode)):
                continue
            if str(form_data.get(f"clear_{provider}", "")).strip():
                if server_mode and username:
                    _auth_module.delete_key(username, provider)
                else:
                    try:
                        from stealthops.keystore import delete_key as _ks_del
                        _ks_del(provider)
                    except ImportError:
                        pass
                changes += 1
                continue
            value = str(form_data.get(f"key_{provider}", "")).strip()
            if value:
                if server_mode and username:
                    _auth_module.set_key(username, provider, value)
                else:
                    try:
                        from stealthops.keystore import set_key as _ks_set
                        _ks_set(provider, value)
                    except ImportError:
                        pass
                changes += 1
        return changes

    _REPO_URL = "https://github.com/presack/StealthOps"
    _RELEASES_URL = f"{_REPO_URL}/releases/latest"
    _WIN_CMD  = "irm https://github.com/presack/StealthOps/releases/latest/download/install.ps1 | iex"
    _LIN_CMD  = "curl -fsSL https://github.com/presack/StealthOps/releases/latest/download/install.sh | bash"

    @app.get("/download", response_class=HTMLResponse)
    def download_page(request: Request) -> HTMLResponse:
        ua = request.headers.get("user-agent", "").lower()
        is_windows = "windows" in ua

        def _cmd_block(label: str, sublabel: str, cmd: str, copy_id: str, primary: bool) -> str:
            heading_cls = "text-lg font-semibold mb-1" if primary else "text-base font-medium mb-1 text-slate-300"
            box_cls = "bg-slate-900 border border-slate-700 rounded-lg p-4" if primary else "bg-slate-950 border border-slate-800 rounded-lg p-3"
            return f"""
<div class='{box_cls} mb-4'>
  <p class='{heading_cls}'>{label}</p>
  <p class='text-xs text-slate-400 mb-2'>{sublabel}</p>
  <div class='flex items-center gap-2'>
    <code id='{copy_id}' class='flex-1 text-sm text-cyan-300 break-all'>{html.escape(cmd)}</code>
    <button onclick="navigator.clipboard.writeText(document.getElementById('{copy_id}').textContent).then(()=>{{this.textContent='Copied!';setTimeout(()=>this.textContent='Copy',1500)}})"
      class='shrink-0 px-3 py-1 text-xs rounded bg-slate-700 hover:bg-slate-600 text-slate-200'>Copy</button>
  </div>
</div>"""

        if is_windows:
            primary_block = _cmd_block("Windows", "Open PowerShell — no admin required", _WIN_CMD, "win-cmd", True)
            secondary_block = _cmd_block("Linux (x86_64)", "Run in your terminal", _LIN_CMD, "lin-cmd", False)
        else:
            primary_block = _cmd_block("Linux (x86_64)", "Run in your terminal", _LIN_CMD, "lin-cmd", True)
            secondary_block = _cmd_block("Windows", "Open PowerShell — no admin required", _WIN_CMD, "win-cmd", False)

        return HTMLResponse(f"""<!doctype html><html>
<head><meta charset='utf-8'/><meta name='viewport' content='width=device-width,initial-scale=1'/>
<title>Install StealthOps</title>{STYLESHEET_TAG}</head>
<body class='bg-slate-950 text-slate-100 min-h-screen'>
<main class='max-w-2xl mx-auto p-8'>
  <div class='mb-6'>
    <a href='/' class='text-slate-400 hover:text-slate-200 text-sm'>&#8592; Back</a>
  </div>
  <h1 class='text-3xl font-bold mb-1'>Install StealthOps</h1>
  <p class='text-slate-400 text-sm mb-8'>Privacy-first infrastructure-investigation workbench</p>
  {primary_block}
  <p class='text-xs text-slate-500 mb-6'>Opens a new terminal and run: <code class='text-slate-300'>stealthops --console</code></p>
  <hr class='border-slate-800 mb-6'/>
  <p class='text-sm text-slate-400 mb-3'>Other platforms</p>
  {secondary_block}
  <p class='text-xs text-slate-500 mt-6'>
    Direct downloads and release notes on
    <a href='{html.escape(_RELEASES_URL)}' class='text-cyan-400 hover:underline' target='_blank'>GitHub Releases</a>.
  </p>
</main>
</body></html>""")

    if server_mode:
        @app.get("/login", response_class=HTMLResponse)
        def login_page() -> HTMLResponse:
            return HTMLResponse(_render_login())

        from stealthops.web_security import LoginThrottle
        login_throttle = LoginThrottle()

        @app.post("/login", response_class=HTMLResponse)
        def login_submit(
            request: Request,
            username: str = Form(""),
            password: str = Form(""),
        ) -> HTMLResponse:
            ip = client_ip(request)
            wait = login_throttle.wait_seconds(ip, username)
            if wait > 0:
                return HTMLResponse(_render_login(f"Too many failed sign-ins: try again in {int(wait) + 1} s."),
                                    status_code=429, headers={"Retry-After": str(int(wait) + 1)})
            if _auth_module.verify_user(username, password):
                login_throttle.succeeded(ip, username)
                token = _auth_module.create_session(username.strip().lower())
                from fastapi.responses import RedirectResponse
                resp = RedirectResponse("/", status_code=302)
                resp.set_cookie("so_session", token, httponly=True, samesite="strict", max_age=7 * 86400,
                                secure=request.url.scheme == "https")
                return resp
            login_throttle.failed(ip, username)
            return HTMLResponse(_render_login("Invalid username or password."), status_code=401)

        @app.post("/logout")
        def logout(request: Request) -> HTMLResponse:
            token = request.cookies.get("so_session", "")
            if token:
                _auth_module.delete_session(token)
            from fastapi.responses import RedirectResponse
            resp = RedirectResponse("/login", status_code=302)
            resp.delete_cookie("so_session")
            return resp

        @app.get("/account", response_class=HTMLResponse)
        def account_page(request: Request) -> HTMLResponse:
            from starlette.responses import RedirectResponse
            return RedirectResponse(url="/settings", status_code=302)

        @app.post("/account/password", response_class=HTMLResponse)
        def account_change_password(
            request: Request,
            old_password: str = Form(""),
            new_password: str = Form(""),
            confirm_password: str = Form(""),
        ) -> HTMLResponse:
            username = getattr(request.state, "username", "")
            if new_password != confirm_password:
                return HTMLResponse(_render_settings_page(request, error="New passwords do not match.", section="password"))
            if not new_password:
                return HTMLResponse(_render_settings_page(request, error="New password cannot be empty.", section="password"))
            if _auth_module.change_password(username, old_password, new_password):
                return HTMLResponse(_render_settings_page(request, notice="Password updated successfully.", section="password"))
            return HTMLResponse(_render_settings_page(request, error="Current password is incorrect.", section="password"))

    # Cross-site protection (CSRF token, Origin / Sec-Fetch-Site, Host allow-list): outermost,
    # so it runs before the login middlewares and covers every route.
    from stealthops.web_security import CsrfGuard, TokenSource, LOOPBACK_HOSTS
    allowed_hosts = None
    if not (server_mode or training_mode or allow_remote_personal):
        allowed_hosts = set(LOOPBACK_HOSTS)
        if host and host not in {"0.0.0.0", "::"}:
            allowed_hosts.add(host)
    app.add_middleware(CsrfGuard, tokens=TokenSource("so_session" if server_mode else None),
                       allowed_hosts=allowed_hosts)
    return app
