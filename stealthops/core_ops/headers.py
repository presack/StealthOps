"""StealthQueryEngine mixin: HTTP header inspection: the one step the target sees (Tor-routed outside public mode).

Moved verbatim from the old single-file module; the class is assembled in
stealthops/core_ops/__init__.py.
"""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlparse

import requests.adapters

from stealthops.core_ops._common import HTTP_TIMEOUT_SECONDS, PASSIVE_SKIP_NOTE, routed_get


class HeadersMixin:
    def header_inspect(self, url: str) -> dict[str, Any]:
        target = url if url.startswith(("http://", "https://")) else f"https://{url}"
        if self.config.passive_only:
            return {"url": target, "skipped": True, "skip_reason": PASSIVE_SKIP_NOTE}
        try:
            proxies = self._proxies_for("target")
        except RuntimeError as exc:
            return {"url": target, "header_error": self._short_error(exc), "tor_routed": False}
        tor_routed = bool(proxies)
        route_warning = "non-tor fallback used" if (self.uses_tor("target") and not proxies) else None

        try:
            parsed = urlparse(target)
            if parsed.scheme not in {"http", "https"}:
                return {
                    "url": target,
                    "header_error": "unsupported URL scheme for header inspection",
                    "tor_routed": tor_routed,
                }
            host = str(parsed.hostname or "").strip()
            if not host:
                return {"url": target, "header_error": "invalid URL host", "tor_routed": tor_routed}
            if host.lower() == "localhost" or host.endswith(".local"):
                return {
                    "url": target,
                    "header_error": "blocked: local hostnames are not allowed",
                    "tor_routed": tor_routed,
                }

            resolved_ips: set[str] = set()
            try:
                # Resolve via DoH (routing-aware) rather than the OS resolver,
                # which would leak the target hostname as plaintext DNS.
                if self._is_ip(host):
                    resolved_ips.add(host)
                else:
                    for rtype in ("A", "AAAA"):
                        try:
                            resolved_ips.update(self._route_dns(host, rtype))
                        except Exception:
                            pass
            except OSError:
                # If DNS resolution fails here, allow requests.get to return the canonical error.
                pass

            def blocked_ip_reason(value: str) -> str | None:
                try:
                    ip_obj = ipaddress.ip_address(value)
                except ValueError:
                    return None
                if ip_obj.is_loopback:
                    return "blocked: loopback targets are not allowed"
                if ip_obj.is_private:
                    return "blocked: private IP targets are not allowed"
                if ip_obj.is_link_local:
                    return "blocked: link-local targets are not allowed"
                if ip_obj.is_multicast:
                    return "blocked: multicast targets are not allowed"
                if ip_obj.is_reserved:
                    return "blocked: reserved IP targets are not allowed"
                if ip_obj.is_unspecified:
                    return "blocked: unspecified IP targets are not allowed"
                if str(ip_obj) in {"169.254.169.254", "100.100.100.200"}:
                    return "blocked: cloud metadata endpoint targets are not allowed"
                return None

            host_block = blocked_ip_reason(host)
            if host_block:
                return {"url": target, "header_error": host_block, "tor_routed": tor_routed}

            for resolved in resolved_ips:
                reason = blocked_ip_reason(resolved)
                if reason:
                    return {"url": target, "header_error": reason, "tor_routed": tor_routed}
        except Exception:
            # Continue and surface canonical request failure below.
            pass

        try:
            response = routed_get(
                target,
                proxies,
                timeout=HTTP_TIMEOUT_SECONDS,
                allow_redirects=True,
            )
            out = {
                "url": target,
                "status_code": response.status_code,
                "final_url": response.url,
                "headers": dict(response.headers),
                "tor_routed": tor_routed,
            }
            if tor_routed and self._looks_like_tor_challenge(response):
                out["header_warning"] = (
                    "site appears to block or challenge Tor exits; headers may reflect "
                    "the challenge page, not the real site"
                )
            if route_warning:
                out["header_warning"] = "; ".join(w for w in (route_warning, out.get("header_warning")) if w)
            return out
        except Exception as exc:
            if tor_routed:
                self._tor_failed()
            return {"url": target, "header_error": self._short_error(exc), "tor_routed": tor_routed}

    @staticmethod
    def _looks_like_tor_challenge(response: requests.Response) -> bool:
        headers = {k.lower(): str(v).lower() for k, v in response.headers.items()}
        if headers.get("cf-mitigated") == "challenge":
            return True
        if response.status_code in (403, 429, 503) and (
            "cloudflare" in headers.get("server", "") or "akamai" in headers.get("server", "")
            or "x-amzn-waf-action" in headers or "x-sucuri-id" in headers
        ):
            return True
        return False
