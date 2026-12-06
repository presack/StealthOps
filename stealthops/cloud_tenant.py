"""Cloud tenant discovery - Microsoft 365 / Entra ID and Google Workspace.

Zero project-level imports. Network calls take caller-supplied proxies and a
DNS lookup callable so the engine's routing rules (Tor/DoH vs direct) apply.

Microsoft endpoints (unauthenticated, keyless, no documented quota):
  - OpenID config: login.microsoftonline.com/{domain}/v2.0/.well-known/openid-configuration
      -> tenant ID (issuer), region scope, cloud instance (commercial / US Gov / China)
  - User realm:   login.microsoftonline.com/getuserrealm.srf?login=user@{domain}&json=1
      -> Managed/Federated, org brand name, federated IdP sign-in URL (ADFS/Okta/Ping)
DNS-derived signals reuse the core TXT/MX results plus three cheap CNAME lookups:
  selector1/selector2._domainkey (M365 DKIM -> initial <tenant>.onmicrosoft.com name)
  and autodiscover (-> autodiscover.outlook.com).
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable
from urllib.parse import quote, urlparse

import requests

MS_TIMEOUT_SECONDS = 8
_LOGIN_HOST = "https://login.microsoftonline.com"
_GUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_MS_TXT_RE = re.compile(r"^ms=ms\d+$", re.I)


def _short(exc: Exception, max_len: int = 120) -> str:
    text = str(exc).strip().splitlines()[0] if str(exc).strip() else exc.__class__.__name__
    return text if len(text) <= max_len else text[: max_len - 3] + "..."


# ---------------------------------------------------------------------------
# Microsoft endpoints
# ---------------------------------------------------------------------------

def _openid(domain: str, proxies: dict[str, str] | None) -> dict[str, Any]:
    url = f"{_LOGIN_HOST}/{quote(domain, safe='.-')}/v2.0/.well-known/openid-configuration"
    try:
        resp = requests.get(url, proxies=proxies, timeout=MS_TIMEOUT_SECONDS)
    except requests.RequestException as exc:
        return {"error": _short(exc)}
    try:
        data = resp.json()
    except ValueError:
        return {"error": f"HTTP {resp.status_code} (non-JSON)"}
    if not isinstance(data, dict):
        return {"error": f"HTTP {resp.status_code} (unexpected body)"}
    if data.get("error"):
        # AADSTS90002 invalid_tenant = clean negative, not a failure
        if str(data.get("error")) == "invalid_tenant" or "AADSTS90002" in str(data.get("error_description", "")):
            return {"found": False}
        return {"error": str(data.get("error_description") or data.get("error"))[:160]}
    match = _GUID_RE.search(str(data.get("issuer") or data.get("token_endpoint") or ""))
    if not match:
        return {"found": False}
    return {
        "found": True,
        "tenant_id": match.group(0).lower(),
        "region_scope": str(data.get("tenant_region_scope") or ""),
        "region_sub_scope": str(data.get("tenant_region_sub_scope") or ""),
        "cloud_instance": str(data.get("cloud_instance_name") or ""),
    }


def _realm(domain: str, proxies: dict[str, str] | None) -> dict[str, Any]:
    url = f"{_LOGIN_HOST}/getuserrealm.srf"
    try:
        resp = requests.get(
            url,
            params={"login": f"user@{domain}", "json": "1"},
            proxies=proxies,
            timeout=MS_TIMEOUT_SECONDS,
        )
        data = resp.json()
    except (requests.RequestException, ValueError) as exc:
        return {"error": _short(exc)}
    if not isinstance(data, dict):
        return {"error": "unexpected realm response"}
    out: dict[str, Any] = {"namespace_type": str(data.get("NameSpaceType") or "")}
    if data.get("FederationBrandName"):
        out["brand_name"] = str(data["FederationBrandName"])
    auth_url = str(data.get("AuthURL") or "").strip()
    if auth_url:
        out["auth_url"] = auth_url.split("?", 1)[0]
        out["auth_host"] = urlparse(auth_url).hostname or ""
    if data.get("CloudInstanceName"):
        out["cloud_instance"] = str(data["CloudInstanceName"])
    return out


def _cloud_label(cloud: str, scope: str, sub_scope: str) -> str:
    cloud_l, scope_u, sub_u = cloud.lower(), scope.upper(), sub_scope.upper()
    if cloud_l.endswith(".cn") or "chinacloud" in cloud_l:
        return "China (21Vianet)"
    if cloud_l.endswith(".us") or scope_u in ("USGOV", "USG"):
        if sub_u == "DOD":
            return "US Government - DoD"
        if sub_u == "DODCON":
            return "US Government - GCC High"
        return "US Government (GCC High / DoD)"
    if sub_u == "GCC":
        return "US Government - GCC (commercial cloud)"
    return "Commercial" if cloud_l else ""


def _onmicrosoft_from_dkim(cname: str) -> str:
    """selector1-x._domainkey.<tenant>.onmicrosoft.com -> <tenant>.onmicrosoft.com.

    Also handles the newer selector1-x._domainkey.<tenant>.<region>-v1.dkim.mail.microsoft form.
    """
    value = cname.strip().rstrip(".")
    lower = value.lower()
    if "._domainkey." not in lower:
        return ""
    tail = value[lower.index("._domainkey.") + len("._domainkey."):]
    tail_l = tail.lower()
    if tail_l.endswith(".onmicrosoft.com"):
        return tail
    if tail_l.endswith(".dkim.mail.microsoft"):
        label = tail.split(".", 1)[0]
        return f"{label}.onmicrosoft.com" if label else ""
    return ""


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def probe(
    domain: str,
    proxies: dict[str, str] | None,
    dns_query: Callable[[str, str], list[str]],
) -> dict[str, Any]:
    """Run the network half: Microsoft endpoints + DKIM/autodiscover CNAMEs, in parallel."""
    domain = domain.strip().strip(".").lower()

    def cname(name: str) -> list[str]:
        try:
            return [str(v).rstrip(".") for v in dns_query(name, "CNAME")]
        except Exception:
            return []

    with ThreadPoolExecutor(max_workers=5) as pool:
        f_openid = pool.submit(_openid, domain, proxies)
        f_realm = pool.submit(_realm, domain, proxies)
        f_dkim1 = pool.submit(cname, f"selector1._domainkey.{domain}")
        f_dkim2 = pool.submit(cname, f"selector2._domainkey.{domain}")
        f_auto = pool.submit(cname, f"autodiscover.{domain}")
        return {
            "domain": domain,
            "openid": f_openid.result(),
            "realm": f_realm.result(),
            "dkim_cnames": f_dkim1.result() + f_dkim2.result(),
            "autodiscover_cnames": f_auto.result(),
            "tor_routed": bool(proxies),
        }


def _txt_values(txt: list[Any]) -> list[str]:
    out = []
    for raw in txt or []:
        # DoH/dnspython return quoted, possibly split strings: "v=spf1 ..." "...more"
        text = str(raw).strip()
        text = re.sub(r'"\s+"', "", text).strip('"').strip()
        if text:
            out.append(text)
    return out


def build(raw: dict[str, Any], txt: list[Any], mx: list[dict[str, Any]]) -> dict[str, Any]:
    """Combine probe() output with core TXT/MX records into the report section."""
    domain = str(raw.get("domain") or "")
    openid = raw.get("openid") or {}
    realm = raw.get("realm") or {}
    txt_values = _txt_values(txt)
    txt_lower = [t.lower() for t in txt_values]
    mx_hosts = [str(m.get("host") or "").rstrip(".").lower() for m in mx or [] if isinstance(m, dict)]
    spf = " ".join(t for t in txt_lower if t.startswith("v=spf1"))

    # ---- Microsoft ----
    ms: dict[str, Any] = {}
    namespace = str(realm.get("namespace_type") or "")
    found = bool(openid.get("found")) or namespace in ("Managed", "Federated")
    # Consumer mail domains (gmail.com, outlook.com, ...) federate to Microsoft
    # personal accounts (MSA, "Windows Live" / login.live.com) — not an org tenant.
    auth_host = str(realm.get("auth_host") or "").lower()
    if found and (auth_host.endswith("login.live.com") or str(realm.get("brand_name") or "") == "Windows Live"):
        ms["consumer"] = True
        found = False
    ms["found"] = found
    if openid.get("tenant_id"):
        ms["tenant_id"] = openid["tenant_id"]
    if found:
        if namespace and namespace != "Unknown":
            ms["auth_type"] = namespace
        for key in ("brand_name", "auth_host", "auth_url"):
            if realm.get(key):
                ms[key] = realm[key]
        cloud = str(openid.get("cloud_instance") or realm.get("cloud_instance") or "")
        label = _cloud_label(cloud, str(openid.get("region_scope") or ""), str(openid.get("region_sub_scope") or ""))
        if label:
            ms["cloud"] = label
        if openid.get("region_scope"):
            ms["region"] = openid["region_scope"] + (f"/{openid['region_sub_scope']}" if openid.get("region_sub_scope") else "")
    errors = [str(v) for v in (openid.get("error"), realm.get("error")) if v]
    if errors and not found:
        ms["error"] = "; ".join(errors)

    ms_signals: list[str] = []
    onmicrosoft = ""
    for c in raw.get("dkim_cnames") or []:
        onmicrosoft = onmicrosoft or _onmicrosoft_from_dkim(c)
    if onmicrosoft:
        ms["onmicrosoft_domain"] = onmicrosoft
        ms_signals.append(f"DKIM -> {onmicrosoft}")
    ms_mx = [h for h in mx_hosts if h.endswith(".mail.protection.outlook.com") or h.endswith(".mx.microsoft")]
    if ms_mx:
        ms_signals.append(f"MX -> {ms_mx[0]}")
    if "include:spf.protection.outlook.com" in spf:
        ms_signals.append("SPF include:spf.protection.outlook.com")
    ms_tokens = [t for t in txt_values if _MS_TXT_RE.match(t)]
    for token in ms_tokens:
        ms_signals.append(f"TXT {token}")
    if any(c.lower().rstrip(".") == "autodiscover.outlook.com" for c in raw.get("autodiscover_cnames") or []):
        ms_signals.append("autodiscover -> autodiscover.outlook.com")
    if ms_signals:
        ms["dns_signals"] = ms_signals

    # ---- Google ----
    google: dict[str, Any] = {}
    g_mx = [h for h in mx_hosts if h.endswith("aspmx.l.google.com") or h.endswith("googlemail.com") or h == "smtp.google.com"]
    g_spf = "include:_spf.google.com" in spf
    if g_mx:
        google["workspace"] = "yes"
    elif g_spf:
        google["workspace"] = "likely"
    g_signals: list[str] = []
    if g_mx:
        g_signals.append(f"MX -> {g_mx[0]}")
    if g_spf:
        g_signals.append("SPF include:_spf.google.com")
    if g_signals:
        google["dns_signals"] = g_signals
    tokens = []
    for t in txt_values:
        if t.lower().startswith("google-site-verification="):
            token = t.split("=", 1)[1].strip()
            if token and token not in tokens:
                tokens.append(token)
    if tokens:
        google["site_verification"] = tokens

    out = {
        "domain": domain,
        "microsoft": ms,
        "google": google,
        "tor_routed": bool(raw.get("tor_routed")),
    }
    if raw.get("route_warning"):
        out["route_warning"] = str(raw["route_warning"])
    return out


def format_lines(section: dict[str, Any]) -> list[str]:
    """Plain-text lines for the CLI/PDF report (no section header)."""
    lines: list[str] = []
    ms = section.get("microsoft") or {}
    google = section.get("google") or {}
    if ms.get("found"):
        via = f" (via parent domain {ms['via_parent']})" if ms.get("via_parent") else ""
        lines.append(f"Microsoft 365 / Entra: tenant found{via}")
        if ms.get("tenant_id"):
            lines.append(f"  Tenant ID: {ms['tenant_id']}")
        if ms.get("brand_name"):
            lines.append(f"  Org Name: {ms['brand_name']}")
        if ms.get("onmicrosoft_domain"):
            lines.append(f"  Initial Domain: {ms['onmicrosoft_domain']}")
        if ms.get("auth_type"):
            auth = ms["auth_type"]
            if ms.get("auth_host"):
                auth += f" -> {ms['auth_host']}"
            lines.append(f"  Auth: {auth}")
        cloud_bits = [b for b in (ms.get("cloud"), f"region {ms['region']}" if ms.get("region") else "") if b]
        if cloud_bits:
            lines.append(f"  Cloud: {' | '.join(cloud_bits)}")
    elif ms.get("consumer"):
        lines.append("Microsoft 365 / Entra: consumer accounts (Microsoft account / login.live.com) - not an org tenant")
    elif ms.get("error"):
        lines.append(f"Microsoft 365 / Entra: lookup failed - {ms['error']}")
    else:
        lines.append("Microsoft 365 / Entra: no tenant")
    if ms.get("dns_signals"):
        if not ms.get("found") and not ms.get("onmicrosoft_domain"):
            lines.append("  (DNS shows Microsoft signals without a tenant match)")
        lines.append(f"  DNS Signals: {'; '.join(ms['dns_signals'])}")

    if google.get("workspace"):
        lines.append(f"Google Workspace: {google['workspace']}")
        lines.append(f"  DNS Signals: {'; '.join(google.get('dns_signals') or [])}")
    else:
        lines.append(
            "Google Workspace: not checked (passive-only: needs live DNS)"
            if section.get("dns_skipped") else "Google Workspace: no signals"
        )
    if google.get("site_verification"):
        lines.append(f"  Site Verification: {', '.join(google['site_verification'])}")
    if section.get("tor_routed"):
        lines.append("Route: via Tor")
    if section.get("route_warning"):
        lines.append(f"Route Warning: {section['route_warning']}")
    return lines
